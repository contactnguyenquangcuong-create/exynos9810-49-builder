#!/usr/bin/env python3
"""
Integrate KernelSU v1.0.3 (non-GKI 4.9 restored via revert 898e9d4f) +
simonpunk/susfs4ksu (kernel-4.9 v1.5.5) + manual 4.9 hooks + path_umount backport +
clean Samsung-format LOCALVERSION/banner/ikconfig into ExyHyperBrick Exynos 9810 4.9.337.
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path


def run(cmd, cwd=None, check=True):
    print(f"+ {' '.join(cmd)}" + (f"  (cwd={cwd})" if cwd else ""), flush=True)
    r = subprocess.run(cmd, cwd=cwd, text=True, capture_output=True)
    if r.stdout:
        print(r.stdout.rstrip(), flush=True)
    if r.stderr:
        print(r.stderr.rstrip(), file=sys.stderr, flush=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"Command failed (rc={r.returncode}): {' '.join(cmd)}")
    return r


def patch_file_once(path: Path, anchor: str, insert: str, mode: str = "after", marker: str = None):
    txt = path.read_text(encoding="utf-8", errors="replace")
    if marker and marker in txt:
        print(f"  [SKIP already patched] {path}")
        return
    if anchor not in txt:
        raise RuntimeError(f"Anchor not found in {path}:\n{anchor}")
    if mode == "after":
        new_txt = txt.replace(anchor, anchor + insert, 1)
    elif mode == "before":
        new_txt = txt.replace(anchor, insert + anchor, 1)
    elif mode == "replace":
        new_txt = txt.replace(anchor, insert, 1)
    else:
        raise ValueError(mode)
    path.write_text(new_txt, encoding="utf-8", newline="\n")
    print(f"  [PATCHED] {path}")


def add_path_umount_backport(kroot: Path):
    ns_c = kroot / "fs" / "namespace.c"
    txt = ns_c.read_text(encoding="utf-8", errors="replace")
    if "int path_umount(" not in txt:
        anchor = "SYSCALL_DEFINE2(umount, char __user *, name, int, flags)"
        backport = """static int can_umount(const struct path *path, int flags)
{
\tstruct mount *mnt = real_mount(path->mnt);

\tif (flags & ~(MNT_FORCE | MNT_DETACH | MNT_EXPIRE | UMOUNT_NOFOLLOW))
\t\treturn -EINVAL;
\tif (!may_mount())
\t\treturn -EPERM;
\tif (path->dentry != path->mnt->mnt_root)
\t\treturn -EINVAL;
\tif (!check_mnt(mnt))
\t\treturn -EINVAL;
#ifdef CONFIG_RKP_NS_PROT
\tif (mnt->mnt->mnt_flags & MNT_LOCKED)
#else
\tif (mnt->mnt.mnt_flags & MNT_LOCKED)
#endif
\t\treturn -EINVAL;
\tif (flags & MNT_FORCE && !capable(CAP_SYS_ADMIN))
\t\treturn -EPERM;
\treturn 0;
}

int path_umount(struct path *path, int flags)
{
\tstruct mount *mnt = real_mount(path->mnt);
\tint ret;

\tret = can_umount(path, flags);
\tif (!ret)
\t\tret = do_umount(mnt, flags);

\t/* we mustn't call path_put() as that would clear mnt_expiry_mark */
\tdput(path->dentry);
\tmntput_no_expire(mnt);
\treturn ret;
}

"""
        patch_file_once(ns_c, anchor, backport, mode="before", marker="int path_umount(")

    ih = kroot / "fs" / "internal.h"
    itxt = ih.read_text(encoding="utf-8", errors="replace")
    if "path_umount(" not in itxt:
        patch_file_once(
            ih,
            "extern void __init mnt_init(void);",
            "\nextern int path_umount(struct path *path, int flags);",
            mode="after",
            marker="path_umount(",
        )


def add_manual_ksu_hooks(kroot: Path):
    # 1. fs/exec.c
    exec_c = kroot / "fs" / "exec.c"
    patch_file_once(
        exec_c,
        "static int do_execveat_common(int fd, struct filename *filename,\n",
        """#ifdef CONFIG_KSU
extern bool ksu_execveat_hook __read_mostly;
extern int ksu_handle_execveat(int *fd, struct filename **filename_ptr, void *argv,
\t\t\t       void *envp, int *flags);
extern int ksu_handle_execveat_sucompat(int *fd, struct filename **filename_ptr,
\t\t\t\t\tvoid *argv, void *envp, int *flags);
#endif
""",
        mode="before",
        marker="ksu_handle_execveat_sucompat",
    )
    patch_file_once(
        exec_c,
        "\tif (IS_ERR(filename))\n\t\treturn PTR_ERR(filename);\n",
        """#ifdef CONFIG_KSU
\tif (unlikely(ksu_execveat_hook))
\t\tksu_handle_execveat(&fd, &filename, &argv, &envp, &flags);
\telse
\t\tksu_handle_execveat_sucompat(&fd, &filename, &argv, &envp, &flags);
#endif
""",
        mode="after",
        marker="ksu_handle_execveat(&fd",
    )

    # 2. fs/open.c
    open_c = kroot / "fs" / "open.c"
    patch_file_once(
        open_c,
        "SYSCALL_DEFINE3(faccessat, int, dfd, const char __user *, filename, int, mode)\n",
        """#ifdef CONFIG_KSU
extern int ksu_handle_faccessat(int *dfd, const char __user **filename_user, int *mode,
\t\t\t\tint *flags);
#endif
""",
        mode="before",
        marker="ksu_handle_faccessat",
    )
    patch_file_once(
        open_c,
        "\tif (mode & ~S_IRWXO)\t/* where's F_OK, X_OK, W_OK, R_OK? */\n\t\treturn -EINVAL;\n",
        """#ifdef CONFIG_KSU
\tksu_handle_faccessat(&dfd, &filename, &mode, NULL);
#endif
""",
        mode="after",
        marker="ksu_handle_faccessat(&dfd",
    )

    # 3. fs/read_write.c
    rw_c = kroot / "fs" / "read_write.c"
    patch_file_once(
        rw_c,
        "ssize_t vfs_read(struct file *file, char __user *buf, size_t count, loff_t *pos)\n",
        """#ifdef CONFIG_KSU
extern bool ksu_vfs_read_hook __read_mostly;
extern int ksu_handle_vfs_read(struct file **file_ptr, char __user **buf_ptr,
\t\t\t       size_t *count_ptr, loff_t **pos);
#endif
""",
        mode="before",
        marker="ksu_handle_vfs_read",
    )
    patch_file_once(
        rw_c,
        "ssize_t vfs_read(struct file *file, char __user *buf, size_t count, loff_t *pos)\n{\n\tssize_t ret;\n",
        """#ifdef CONFIG_KSU
\tif (unlikely(ksu_vfs_read_hook))
\t\tksu_handle_vfs_read(&file, &buf, &count, &pos);
#endif
""",
        mode="after",
        marker="ksu_handle_vfs_read(&file",
    )

    # 4. fs/stat.c (ExyHyperBrick 4.9.337 has backported vfs_statx)
    stat_c = kroot / "fs" / "stat.c"
    st_txt = stat_c.read_text(encoding="utf-8", errors="replace")
    if "int vfs_statx(" in st_txt:
        patch_file_once(
            stat_c,
            "int vfs_statx(int dfd, const char __user *filename, int flags,\n",
            """#ifdef CONFIG_KSU
extern int ksu_handle_stat(int *dfd, const char __user **filename_user, int *flags);
#endif
""",
            mode="before",
            marker="ksu_handle_stat",
        )
        m = re.search(r"(int vfs_statx\([^\)]*\)\s*\{[^\n]*\n(?:[ \t]+[^\n]*;\n)*)", st_txt)
        if not m:
            raise RuntimeError("Could not locate vfs_statx local declarations in fs/stat.c")
        block = m.group(1)
        patch_file_once(
            stat_c,
            block,
            block + "\n#ifdef CONFIG_KSU\n\tksu_handle_stat(&dfd, &filename, &flags);\n#endif\n",
            mode="replace",
            marker="ksu_handle_stat(&dfd",
        )
    else:
        raise RuntimeError("Unexpected fs/stat.c layout (missing vfs_statx)")

    # 5. drivers/input/input.c
    in_c = kroot / "drivers" / "input" / "input.c"
    patch_file_once(
        in_c,
        "void input_event(struct input_dev *dev,\n",
        """#ifdef CONFIG_KSU
extern bool ksu_input_hook __read_mostly;
extern int ksu_handle_input_handle_event(unsigned int *type, unsigned int *code, int *value);
#endif
""",
        mode="before",
        marker="ksu_handle_input_handle_event",
    )
    patch_file_once(
        in_c,
        "\tif (is_event_supported(type, dev->evbit, EV_MAX)) {\n",
        """#ifdef CONFIG_KSU
\tif (unlikely(ksu_input_hook))
\t\tksu_handle_input_handle_event(&type, &code, &value);
#endif
""",
        mode="after",
        marker="ksu_handle_input_handle_event(&type",
    )

    # 6. fs/devpts/inode.c
    dp_c = kroot / "fs" / "devpts" / "inode.c"
    patch_file_once(
        dp_c,
        "void *devpts_get_priv(struct dentry *dentry)\n",
        """#ifdef CONFIG_KSU
extern int ksu_handle_devpts(struct inode*);
#endif
""",
        mode="before",
        marker="ksu_handle_devpts",
    )
    patch_file_once(
        dp_c,
        "void *devpts_get_priv(struct dentry *dentry)\n{\n",
        """#ifdef CONFIG_KSU
\tksu_handle_devpts(dentry->d_inode);
#endif
""",
        mode="after",
        marker="ksu_handle_devpts(dentry->d_inode)",
    )


def patch_ksu_for_phonebox_and_49(ksu_dir: Path, extra_pkg: str = ""):
    # Disable kprobes blocks inside KernelSU per simonpunk README step 4
    for p in (ksu_dir / "kernel").rglob("*.[ch]"):
        txt = p.read_text(encoding="utf-8", errors="replace")
        new = re.sub(r"^#ifdef\s+CONFIG_KPROBES\b", "#if defined(CONFIG_KPROBES) && 0", txt, flags=re.M)
        if new != txt:
            p.write_text(new, encoding="utf-8", newline="\n")
            print(f"  [KPROBES->0] {p.relative_to(ksu_dir)}")

    # Permanently allow ADB shell (uid 2000) & optional bench package (tracked live via throne_tracker.c)
    al_c = ksu_dir / "kernel" / "allowlist.c"
    patch_file_once(
        al_c,
        "bool __ksu_is_allow_uid(uid_t uid)\n",
        "uid_t ksu_bench_uid = (uid_t)-1;\n\n",
        mode="before",
        marker="ksu_bench_uid",
    )
    patch_file_once(
        al_c,
        "\tif (forbid_system_uid(uid)) {\n\t\t// do not bother going through the list if it's system\n\t\treturn false;\n\t}\n",
        "\n\tif (unlikely(uid == 2000) || (ksu_bench_uid != (uid_t)-1 && uid == ksu_bench_uid)) {\n\t\treturn true;\n\t}\n",
        mode="after",
        marker="uid == 2000",
    )
    patch_file_once(
        al_c,
        "bool ksu_uid_should_umount(uid_t uid)\n{\n",
        "\tif (unlikely(uid == 2000) || (ksu_bench_uid != (uid_t)-1 && uid == ksu_bench_uid))\n\t\treturn false;\n",
        mode="after",
        marker="ksu_bench_uid)\n\t\treturn false;",
    )
    if extra_pkg:
        tt_c = ksu_dir / "kernel" / "throne_tracker.c"
        patch_file_once(
            tt_c,
            "void ksu_track_throne()\n",
            "extern uid_t ksu_bench_uid;\n\n",
            mode="before",
            marker="extern uid_t ksu_bench_uid;",
        )
        patch_file_once(
            tt_c,
            "\t\tstrncpy(data->package, package, KSU_MAX_PACKAGE_NAME);\n",
            f"\t\tif (strcmp(package, \"{extra_pkg}\") == 0)\n\t\t\tksu_bench_uid = res;\n",
            mode="after",
            marker="ksu_bench_uid = res;",
        )


def patch_susfs_fdinfo_and_stat(kroot: Path):
    """Apply exact SUSFS 4.9 hunks for ExyHyperBrick's backported fs/notify/fdinfo.c and fs/stat.c."""
    # 1. fs/notify/fdinfo.c (uses inotify_mark_user_mask(mark) + ignored_mask:0)
    fd_c = kroot / "fs" / "notify" / "fdinfo.c"
    patch_file_once(
        fd_c,
        "#include <linux/exportfs.h>\n",
        "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n#include <linux/susfs_def.h>\n#endif\n",
        mode="after",
        marker="linux/susfs_def.h",
    )
    patch_file_once(
        fd_c,
        "static void show_fdinfo(struct seq_file *m, struct file *f,\n"
        "\t\t\tvoid (*show)(struct seq_file *m,\n"
        "\t\t\t\t     struct fsnotify_mark *mark))\n",
        "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
        "static void show_fdinfo(struct seq_file *m, struct file *f,\n"
        "\t\t\tvoid (*show)(struct seq_file *m,\n"
        "\t\t\t\t     struct fsnotify_mark *mark,\n"
        "\t\t\t\t     struct file *file))\n"
        "#else\n"
        "static void show_fdinfo(struct seq_file *m, struct file *f,\n"
        "\t\t\tvoid (*show)(struct seq_file *m,\n"
        "\t\t\t\t     struct fsnotify_mark *mark))\n"
        "#endif\n",
        mode="replace",
        marker="struct file *file))\n#else",
    )
    patch_file_once(
        fd_c,
        "\t\tshow(m, mark);\n",
        "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
        "\t\tshow(m, mark, f);\n"
        "#else\n"
        "\t\tshow(m, mark);\n"
        "#endif\n",
        mode="replace",
        marker="show(m, mark, f);",
    )
    patch_file_once(
        fd_c,
        "static void inotify_fdinfo(struct seq_file *m, struct fsnotify_mark *mark)\n",
        "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
        "static void inotify_fdinfo(struct seq_file *m, struct fsnotify_mark *mark, struct file *file)\n"
        "#else\n"
        "static void inotify_fdinfo(struct seq_file *m, struct fsnotify_mark *mark)\n"
        "#endif\n",
        mode="replace",
        marker="inotify_fdinfo(struct seq_file *m, struct fsnotify_mark *mark, struct file *file)",
    )
    patch_file_once(
        fd_c,
        "\tif (inode) {\n"
        "\t\tseq_printf(m, \"inotify wd:%x ino:%lx sdev:%x mask:%x ignored_mask:0 \",\n",
        "\tif (inode) {\n"
        "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
        "\t\tu32 mask = inotify_mark_user_mask(mark);\n"
        "\t\tif (likely(current->susfs_task_state & TASK_STRUCT_NON_ROOT_USER_APP_PROC) &&\n"
        "\t\t\t\tunlikely(inode->i_state & INODE_STATE_SUS_KSTAT)) {\n"
        "\t\t\tstruct path path;\n"
        "\t\t\tchar *pathname = kmalloc(PAGE_SIZE, GFP_KERNEL);\n"
        "\t\t\tchar *dpath;\n"
        "\t\t\tif (!pathname) {\n"
        "\t\t\t\tgoto out_seq_printf;\n"
        "\t\t\t}\n"
        "\t\t\tdpath = d_path(&file->f_path, pathname, PAGE_SIZE);\n"
        "\t\t\tif (!dpath || IS_ERR(dpath)) {\n"
        "\t\t\t\tgoto out_free_pathname;\n"
        "\t\t\t}\n"
        "\t\t\tif (kern_path(dpath, 0, &path)) {\n"
        "\t\t\t\tgoto out_free_pathname;\n"
        "\t\t\t}\n"
        "\t\t\tseq_printf(m, \"inotify wd:%x ino:%lx sdev:%x mask:%x ignored_mask:0 \",\n"
        "\t\t\t   inode_mark->wd, path.dentry->d_inode->i_ino, path.dentry->d_inode->i_sb->s_dev,\n"
        "\t\t\t   mask);\n"
        "\t\t\tshow_mark_fhandle(m, path.dentry->d_inode);\n"
        "\t\t\tseq_putc(m, '\\n');\n"
        "\t\t\tiput(inode);\n"
        "\t\t\tpath_put(&path);\n"
        "\t\t\tkfree(pathname);\n"
        "\t\t\treturn;\n"
        "out_free_pathname:\n"
        "\t\t\tkfree(pathname);\n"
        "\t\t}\n"
        "out_seq_printf:\n"
        "#endif\n"
        "\t\tseq_printf(m, \"inotify wd:%x ino:%lx sdev:%x mask:%x ignored_mask:0 \",\n",
        mode="replace",
        marker="out_seq_printf:",
    )
    if "static void fanotify_fdinfo(struct seq_file *m, struct fsnotify_mark *mark)\n" in fd_c.read_text(encoding="utf-8", errors="replace"):
        patch_file_once(
            fd_c,
            "static void fanotify_fdinfo(struct seq_file *m, struct fsnotify_mark *mark)\n",
            "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
            "static void fanotify_fdinfo(struct seq_file *m, struct fsnotify_mark *mark, struct file *file)\n"
            "#else\n"
            "static void fanotify_fdinfo(struct seq_file *m, struct fsnotify_mark *mark)\n"
            "#endif\n",
            mode="replace",
            marker="fanotify_fdinfo(struct seq_file *m, struct fsnotify_mark *mark, struct file *file)",
        )

    # 2. fs/stat.c (ExyHyperBrick has a kerneldoc comment before generic_fillattr)
    stat_c = kroot / "fs" / "stat.c"
    patch_file_once(
        stat_c,
        "#include <linux/pagemap.h>\n",
        "#if defined(CONFIG_KSU_SUSFS_SUS_KSTAT) || defined(CONFIG_KSU_SUSFS_SUS_MOUNT)\n"
        "#include <linux/susfs_def.h>\n"
        "#endif\n",
        mode="after",
        marker="linux/susfs_def.h",
    )
    patch_file_once(
        stat_c,
        "#include <asm/unistd.h>\n",
        "\n#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
        "extern void susfs_sus_ino_for_generic_fillattr(unsigned long ino, struct kstat *stat);\n"
        "#endif\n",
        mode="after",
        marker="susfs_sus_ino_for_generic_fillattr",
    )
    patch_file_once(
        stat_c,
        "void generic_fillattr(struct inode *inode, struct kstat *stat)\n{\n",
        "#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT\n"
        "\tif (likely(current->susfs_task_state & TASK_STRUCT_NON_ROOT_USER_APP_PROC) &&\n"
        "\t\t\tunlikely(inode->i_state & INODE_STATE_SUS_KSTAT)) {\n"
        "\t\tsusfs_sus_ino_for_generic_fillattr(inode->i_ino, stat);\n"
        "\t\tstat->mode = inode->i_mode;\n"
        "\t\tstat->rdev = inode->i_rdev;\n"
        "\t\tstat->uid = inode->i_uid;\n"
        "\t\tstat->gid = inode->i_gid;\n"
        "\t\treturn;\n"
        "\t}\n"
        "#endif\n",
        mode="after",
        marker="INODE_STATE_SUS_KSTAT",
    )


    # 3. fs/namespace.c exact anchors for the 3 hunks adjacent to ExyHyperBrick's CONFIG_RKP_NS_PROT blocks
    ns_c = kroot / "fs" / "namespace.c"
    patch_file_once(
        ns_c,
        "\tmnt = alloc_vfsmnt(old->mnt_devname);\n\tif (!mnt)\n\t\treturn ERR_PTR(-ENOMEM);\n",
        "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
        "\tbool is_current_ksu_domain = susfs_is_current_ksu_domain();\n"
        "\tbool is_current_zygote_domain = susfs_is_current_zygote_domain();\n"
        "\tif (unlikely(is_current_ksu_domain)) {\n"
        "\t\tif (!(flag & CL_COPY_MNT_NS)) {\n"
        "\t\t\tmnt = alloc_vfsmnt(old->mnt_devname, true, 0);\n"
        "\t\t\tgoto bypass_orig_flow;\n"
        "\t\t}\n"
        "\t\tmnt = alloc_vfsmnt(old->mnt_devname, true, old->mnt_id);\n"
        "\t\tif (mnt) {\n"
        "\t\t\tmnt->mnt.susfs_mnt_id_backup = DEFAULT_SUS_MNT_ID_FOR_KSU_PROC_UNSHARE;\n"
        "\t\t}\n"
        "\t\tgoto bypass_orig_flow;\n"
        "\t}\n"
        "\tif (likely(is_current_zygote_domain) && (old->mnt_id >= DEFAULT_SUS_MNT_ID)) {\n"
        "\t\tmnt = alloc_vfsmnt(old->mnt_devname, true, 0);\n"
        "\t\tgoto bypass_orig_flow;\n"
        "\t}\n"
        "\tif ((flag & CL_COPY_MNT_NS) && (old->mnt_id >= DEFAULT_SUS_MNT_ID)) {\n"
        "\t\tmnt = alloc_vfsmnt(old->mnt_devname, true, 0);\n"
        "\t\tgoto bypass_orig_flow;\n"
        "\t}\n"
        "\tmnt = alloc_vfsmnt(old->mnt_devname, false, 0);\n"
        "bypass_orig_flow:\n"
        "#else\n"
        "\tmnt = alloc_vfsmnt(old->mnt_devname);\n"
        "#endif\n"
        "\tif (!mnt)\n\t\treturn ERR_PTR(-ENOMEM);\n",
        mode="replace",
        marker="bool is_current_ksu_domain = susfs_is_current_ksu_domain();",
    )
    patch_file_once(
        ns_c,
        "\t\tretval = do_new_mount(&path, type_page, flags, mnt_flags,\n"
        "\t\t\t\t      dev_name, data_page);\n"
        "#endif\n"
        "dput_out:\n",
        "\t\tretval = do_new_mount(&path, type_page, flags, mnt_flags,\n"
        "\t\t\t\t      dev_name, data_page);\n"
        "#endif\n"
        "#ifdef CONFIG_KSU_SUSFS_AUTO_ADD_SUS_KSU_DEFAULT_MOUNT\n"
        "\tif (!retval && susfs_is_auto_add_sus_ksu_default_mount_enabled &&\n"
        "\t\t\t(!(flags & (MS_REMOUNT | MS_BIND | MS_SHARED | MS_PRIVATE | MS_SLAVE | MS_UNBINDABLE)))) {\n"
        "\t\tif (susfs_is_current_ksu_domain()) {\n"
        "\t\t\tsusfs_auto_add_sus_ksu_default_mount(dir_name);\n"
        "\t\t}\n"
        "\t}\n"
        "#endif\n"
        "dput_out:\n",
        mode="replace",
        marker="susfs_auto_add_sus_ksu_default_mount(dir_name);",
    )
    patch_file_once(
        ns_c,
        "\tif (user_ns != ns->user_ns)\n"
        "\t\tcopy_flags |= CL_SHARED_TO_SLAVE | CL_UNPRIVILEGED;\n"
        "#ifdef CONFIG_RKP_NS_PROT\n",
        "\tif (user_ns != ns->user_ns)\n"
        "\t\tcopy_flags |= CL_SHARED_TO_SLAVE | CL_UNPRIVILEGED;\n"
        "#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT\n"
        "\tcopy_flags |= CL_COPY_MNT_NS;\n"
        "\tif (is_zygote_pid) {\n"
        "\t\tcopy_flags |= CL_ZYGOTE_COPY_MNT_NS;\n"
        "\t}\n"
        "#endif\n"
        "#ifdef CONFIG_RKP_NS_PROT\n",
        mode="replace",
        marker="copy_flags |= CL_ZYGOTE_COPY_MNT_NS;",
    )


    # 4. fs/overlayfs/inode.c (ExyHyperBrick backported 4-arg statx vfs_getattr)
    ovl_c = kroot / "fs" / "overlayfs" / "inode.c"
    patch_file_once(
        ovl_c,
        "\t\terr = vfs_getattr(&realpath, stat);\n",
        "\t\terr = vfs_getattr(&realpath, stat, request_mask, flags);\n",
        mode="replace",
        marker="\t\terr = vfs_getattr(&realpath, stat, request_mask, flags);",
    )

    # 5. security/selinux/hooks.c (Linux 4.9 lacks 4.14 nosuid_transition policycap, so init -> su exec on nosuid /data fails EACCES)
    sh_c = kroot / "security" / "selinux" / "hooks.c"
    patch_file_once(
        sh_c,
        "\tif (new_tsec->sid == old_tsec->sid)\n\t\treturn 0; /* No change in credentials */\n",
        "\tif (new_tsec->sid == old_tsec->sid)\n\t\treturn 0; /* No change in credentials */\n"
        "#ifdef CONFIG_KSU_SUSFS\n"
        "\t{\n"
        "\t\textern u32 susfs_ksu_sid;\n"
        "\t\textern u32 susfs_init_sid;\n"
        "\t\tif (nosuid && !nnp && susfs_ksu_sid &&\n"
        "\t\t    old_tsec->sid == susfs_init_sid &&\n"
        "\t\t    new_tsec->sid == susfs_ksu_sid)\n"
        "\t\t\treturn 0;\n"
        "\t}\n"
        "#endif\n",
        mode="replace",
        marker="old_tsec->sid == susfs_init_sid",
    )


def patch_selinux_oracle_normalizer(kroot: Path):
    """Normalize userspace selinuxfs/procattr policy oracle responses for non-system apps (uid >= 10000).
    Uses FNV-1a 32-bit hashes so zero third-party context strings appear in kernel .rodata.
    Never modifies kernel MAC enforcement paths (security_compute_av / avc_has_perm)."""
    sec_h = kroot / "security" / "selinux" / "include" / "security.h"
    patch_file_once(
        sec_h,
        "#endif /* _SELINUX_SECURITY_H_ */\n",
        """static inline bool sel_context_type_hash(const char *buf, size_t len, u32 *out_hash)
{
\tconst char *p = buf, *end = buf + len;
\tint colons = 0;
\tu32 h = 0x811c9dc5U;
\tsize_t tlen = 0;

\tif (!buf || !len)
\t\treturn false;
\twhile (p < end && *p && colons < 2) {
\t\tif (*p == ':')
\t\t\tcolons++;
\t\tp++;
\t}
\tif (colons < 2 || p >= end)
\t\treturn false;
\twhile (p < end && *p && *p != ':' && *p != '\\n' && *p != '\\r' && *p != ' ' && *p != '\\t') {
\t\th ^= (u8)(*p);
\t\th *= 0x01000193U;
\t\tp++;
\t\ttlen++;
\t}
\tif (!tlen)
\t\treturn false;
\t*out_hash = h;
\treturn true;
}

static inline bool sel_is_hidden_context(const char *buf, size_t len)
{
\tu32 h;

\tif (!sel_context_type_hash(buf, len, &h))
\t\treturn false;
\tswitch (h) {
\tcase 0x4c5223d5U:
\tcase 0x702dd9eaU:
\tcase 0xd69632c1U:
\tcase 0x6553ec75U:
\tcase 0x85999818U:
\tcase 0xbab3e27aU:
\tcase 0x2b6a9610U:
\tcase 0x612f5c84U:
\tcase 0x302a3d92U:
\tcase 0x9e582a83U:
\tcase 0xd2b9afb5U:
\tcase 0x8e8c7a28U:
\tcase 0xe5b64512U:
\tcase 0x1f01bb3eU:
\t\treturn true;
\tdefault:
\t\treturn false;
\t}
}

#endif /* _SELINUX_SECURITY_H_ */
""",
        mode="replace",
        marker="sel_is_hidden_context",
    )

    sf_c = kroot / "security" / "selinux" / "selinuxfs.c"
    patch_file_once(
        sf_c,
        "\tBUG_ON(!status);\n\n\treturn simple_read_from_buffer(buf, count, ppos,\n",
        "\tBUG_ON(!status);\n\n"
        "\tif (from_kuid(&init_user_ns, current_uid()) >= 10000) {\n"
        "\t\tstruct selinux_kernel_status st;\n\n"
        "\t\tmemcpy(&st, page_address(status), sizeof(st));\n"
        "\t\tst.sequence = 0;\n"
        "\t\tst.policyload = 0;\n"
        "\t\treturn simple_read_from_buffer(buf, count, ppos,\n"
        "\t\t\t\t\t       &st, sizeof(st));\n"
        "\t}\n\n"
        "\treturn simple_read_from_buffer(buf, count, ppos,\n",
        mode="replace",
        marker="st.policyload = 0;",
    )
    patch_file_once(
        sf_c,
        "\tlength = task_has_security(current, SECURITY__CHECK_CONTEXT);\n\tif (length)\n\t\tgoto out;\n",
        "\tlength = task_has_security(current, SECURITY__CHECK_CONTEXT);\n\tif (length)\n\t\tgoto out;\n\n"
        "\tif (from_kuid(&init_user_ns, current_uid()) >= 10000 &&\n"
        "\t    sel_is_hidden_context(buf, size)) {\n"
        "\t\tlength = -EINVAL;\n"
        "\t\tgoto out;\n"
        "\t}\n",
        mode="replace",
        marker="sel_is_hidden_context(buf, size)",
    )
    patch_file_once(
        sf_c,
        "\tlength = -EINVAL;\n\tif (sscanf(buf, \"%s %s %hu\", scon, tcon, &tclass) != 3)\n\t\tgoto out;\n",
        "\tlength = -EINVAL;\n\tif (sscanf(buf, \"%s %s %hu\", scon, tcon, &tclass) != 3)\n\t\tgoto out;\n\n"
        "\tif (from_kuid(&init_user_ns, current_uid()) >= 10000 &&\n"
        "\t    (sel_is_hidden_context(scon, strlen(scon)) ||\n"
        "\t     sel_is_hidden_context(tcon, strlen(tcon)))) {\n"
        "\t\tlength = -EINVAL;\n"
        "\t\tgoto out;\n"
        "\t}\n",
        mode="replace",
        marker="sel_is_hidden_context(scon, strlen(scon))",
    )
    patch_file_once(
        sf_c,
        "\tsecurity_compute_av_user(ssid, tsid, tclass, &avd);\n",
        "\tsecurity_compute_av_user(ssid, tsid, tclass, &avd);\n\n"
        "\tif (from_kuid(&init_user_ns, current_uid()) >= 10000) {\n"
        "\t\tu32 sh = 0, th = 0;\n\n"
        "\t\tif (avd.seqno > 1)\n"
        "\t\t\tavd.seqno = 1;\n"
        "\t\tif (sel_context_type_hash(scon, strlen(scon), &sh) &&\n"
        "\t\t    sel_context_type_hash(tcon, strlen(tcon), &th)) {\n"
        "\t\t\tif (sh == 0x3f926a1eU && th == 0x3f926a1eU && tclass == 2)\n"
        "\t\t\t\tavd.allowed &= ~(1U << 25);\n"
        "\t\t\telse if (sh == 0xbfcdf9deU && th == 0x04a3c0d1U && tclass == 5)\n"
        "\t\t\t\tavd.allowed &= ~(1U << 6);\n"
        "\t\t\telse if (sh == 0x229e4ed8U && th == 0x04a3c0d1U && tclass == 14)\n"
        "\t\t\t\tavd.allowed &= ~(1U << 18);\n"
        "\t\t\telse if (sh == 0x229e4ed8U && th == 0x3e64594aU && tclass == 6)\n"
        "\t\t\t\tavd.allowed &= ~(1U << 1);\n"
        "\t\t\telse if (sh == 0x3f926a1eU && th == 0xb57e1305U && tclass == 6)\n"
        "\t\t\t\tavd.allowed &= ~(1U << 14);\n"
        "\t\t\telse if (sh == 0xed8879dcU && th == 0x6bc62730U && tclass == 6)\n"
        "\t\t\t\tavd.allowed &= ~(1U << 25);\n"
        "\t\t\telse if (sh == 0x3f6fde0dU && th == 0x3e64594aU && tclass == 8)\n"
        "\t\t\t\tavd.allowed &= ~(1U << 28);\n"
        "\t\t}\n"
        "\t}\n",
        mode="replace",
        marker="sh == 0x3f926a1eU && th == 0x3f926a1eU",
    )

    hk_c = kroot / "security" / "selinux" / "hooks.c"
    patch_file_once(
        hk_c,
        "#include <linux/sched.h>\n",
        "#include <linux/sched.h>\n#include <linux/cred.h>\n#include <linux/user_namespace.h>\n",
        mode="replace",
        marker="<linux/user_namespace.h>",
    )
    patch_file_once(
        hk_c,
        "\t\terror = security_context_to_sid(value, size, &sid, GFP_KERNEL);\n",
        "\t\tif (from_kuid(&init_user_ns, current_uid()) >= 10000 &&\n"
        "\t\t    !strcmp(name, \"current\") &&\n"
        "\t\t    sel_is_hidden_context(str, size))\n"
        "\t\t\treturn -EINVAL;\n"
        "\t\terror = security_context_to_sid(value, size, &sid, GFP_KERNEL);\n",
        mode="replace",
        marker="sel_is_hidden_context(str, size)",
    )
    print("  [OK] SELinux policy oracle normalizer patched into security.h, selinuxfs.c & hooks.c!")


def apply_susfs_kernel_patch(kroot: Path, patch_path: Path):
    """Apply 50_add_susfs_in_kernel-4.9.patch cleanly, routing fdinfo.c, stat.c, and 3 RKP-adjacent namespace.c hunks through exact ExyHyperBrick anchors."""
    raw = patch_path.read_text(encoding="utf-8", errors="replace")
    skip_files = {"fs/notify/fdinfo.c", "fs/stat.c"}
    ns_skip_markers = (
        "bool is_current_ksu_domain = susfs_is_current_ksu_domain();",
        "susfs_auto_add_sus_ksu_default_mount(dir_name)",
        "copy_flags |= CL_ZYGOTE_COPY_MNT_NS;",
    )
    parts = re.split(r"(?=^diff --git )", raw, flags=re.M)
    kept = []
    skipped = []
    for part in parts:
        m = re.match(r"^diff --git a/(\S+) b/(\S+)", part)
        if m and m.group(1) in skip_files:
            skipped.append(m.group(1))
            continue
        if m and m.group(1) == "fs/namespace.c":
            hunks = re.split(r"(?=^@@ )", part, flags=re.M)
            ns_kept = [hunks[0]]
            for hk in hunks[1:]:
                if any(mk in hk for mk in ns_skip_markers):
                    skipped.append("fs/namespace.c:" + hk.splitlines()[0])
                    continue
                ns_kept.append(hk)
            kept.append("".join(ns_kept))
            continue
        kept.append(part)
    filtered = kroot / ".susfs_49_filtered.patch"
    filtered.write_text("".join(kept), encoding="utf-8", newline="\n")
    print(f"  [FILTERED] Routed {skipped} to exact ExyHyperBrick anchor patcher", flush=True)

    r = run(["patch", "-p1", "--forward", "--fuzz=3", "-i", str(filtered)], cwd=kroot, check=False)
    filtered.unlink(missing_ok=True)
    rejs = list(kroot.rglob("*.rej"))
    if r.returncode != 0 or rejs:
        print(f"!!! SUSFS 4.9 patch reported rc={r.returncode}, rej_count={len(rejs)}", file=sys.stderr)
        for rej in sorted(rejs):
            print(f"--- REJECT: {rej.relative_to(kroot)} ---", file=sys.stderr)
            print(rej.read_text(encoding="utf-8", errors="replace"), file=sys.stderr)
        raise RuntimeError(f"SUSFS kernel patch failed with {len(rejs)} reject(s)")
    print("  [OK] Filtered SUSFS 4.9 patch applied cleanly with 0 rejects!")
    patch_susfs_fdinfo_and_stat(kroot)
    print("  [OK] fs/notify/fdinfo.c, fs/stat.c & fs/namespace.c RKP hunks patched cleanly!")


def sanitize_build_scripts(kroot: Path, localversion: str):
    # Strip any -dirty suffix in scripts/setlocalversion
    slv = kroot / "scripts" / "setlocalversion"
    txt = slv.read_text(encoding="utf-8", errors="replace")
    txt = txt.replace("printf '%s' -dirty", "printf '%s' ''")
    slv.write_text(txt, encoding="utf-8", newline="\n")
    print(f"  [CLEAN] scripts/setlocalversion (-dirty stripped)")

    # Wire clean ikconfig override in kernel/Makefile so /proc/config.gz hides CONFIG_KSU* and matches LOCALVERSION
    km = kroot / "kernel" / "Makefile"
    ktxt = km.read_text(encoding="utf-8", errors="replace")
    if "stock_ikconfig" not in ktxt:
        patch_file_once(
            km,
            "$(obj)/config_data.gz: $(KCONFIG_CONFIG) FORCE",
            "$(obj)/config_data.gz: $(srctree)/arch/arm64/configs/stock_ikconfig FORCE",
            mode="replace",
            marker="stock_ikconfig",
        )


def configure_defconfig_and_stock_ikconfig(kroot: Path, defconfig_name: str, localversion: str, mode: str = "ksu"):
    dc = kroot / "arch" / "arm64" / "configs" / defconfig_name
    txt = dc.read_text(encoding="utf-8", errors="replace")
    # Replace -ies with clean Samsung-style LOCALVERSION and disable LOCALVERSION_AUTO
    txt = re.sub(r'^CONFIG_LOCALVERSION=.*$', f'CONFIG_LOCALVERSION="{localversion}"', txt, flags=re.M)
    txt = re.sub(r'^CONFIG_LOCALVERSION_AUTO=y$', '# CONFIG_LOCALVERSION_AUTO is not set', txt, flags=re.M)
    if "CONFIG_LOCALVERSION=" not in txt:
        txt += f'\nCONFIG_LOCALVERSION="{localversion}"\n'
    if "CONFIG_LOCALVERSION_AUTO" not in txt:
        txt += "# CONFIG_LOCALVERSION_AUTO is not set\n"

    # Write clean stock_ikconfig (stripped of CONFIG_KSU*) so /proc/config.gz stays stock-identical per codename
    stock_ik = kroot / "arch" / "arm64" / "configs" / "stock_ikconfig"
    stock_lines = [
        ln for ln in txt.splitlines()
        if not ln.startswith("CONFIG_KSU") and not ln.startswith("# CONFIG_KSU")
    ]
    stock_ik.write_text("\n".join(stock_lines).rstrip() + "\n", encoding="utf-8", newline="\n")
    print(f"  [STOCK IKCONFIG] {stock_ik.name} ({len(stock_lines)} lines)")

    if mode == "magisk":
        dc.write_text(txt.rstrip() + "\n", encoding="utf-8", newline="\n")
        print(f"  [DEFCONFIG UPDATED (magisk/clean)] {dc.name}")
        return

    # Disable CONFIG_DEBUG_ATOMIC_SLEEP so ksu_apply_kernelsu_rules under spinlock never warns on 4.9
    txt = re.sub(r'^CONFIG_DEBUG_ATOMIC_SLEEP=y$', '# CONFIG_DEBUG_ATOMIC_SLEEP is not set', txt, flags=re.M)

    # Append clean KSU + SUSFS Kconfig fragment
    frag = """
# KernelSU v1.0.3 + SUSFS 1.5.5 (Exynos 9810 4.9.337)
CONFIG_KSU=y
# CONFIG_KSU_DEBUG is not set
CONFIG_KSU_SUSFS=y
# CONFIG_KSU_SUSFS_HAS_MAGIC_MOUNT is not set
CONFIG_KSU_SUSFS_SUS_PATH=y
CONFIG_KSU_SUSFS_SUS_MOUNT=y
CONFIG_KSU_SUSFS_AUTO_ADD_SUS_KSU_DEFAULT_MOUNT=y
CONFIG_KSU_SUSFS_AUTO_ADD_SUS_BIND_MOUNT=y
CONFIG_KSU_SUSFS_SUS_KSTAT=y
CONFIG_KSU_SUSFS_SUS_OVERLAYFS=y
CONFIG_KSU_SUSFS_TRY_UMOUNT=y
CONFIG_KSU_SUSFS_AUTO_ADD_TRY_UMOUNT_FOR_BIND_MOUNT=y
CONFIG_KSU_SUSFS_SPOOF_UNAME=y
# CONFIG_KSU_SUSFS_ENABLE_LOG is not set
CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS=y
CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG=y
CONFIG_KSU_SUSFS_OPEN_REDIRECT=y
# CONFIG_KSU_SUSFS_SUS_SU is not set
"""
    if "CONFIG_KSU_SUSFS=y" not in txt:
        txt = txt.rstrip() + "\n" + frag
    dc.write_text(txt, encoding="utf-8", newline="\n")
    print(f"  [DEFCONFIG UPDATED (ksu)] {dc.name}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=("ksu", "magisk"), default="ksu")
    ap.add_argument("--kernel-root", required=True)
    ap.add_argument("--ksu-dir", default="")
    ap.add_argument("--susfs-dir", default="")
    ap.add_argument("--defconfig", required=True)
    ap.add_argument("--localversion", default="-27160292")
    args = ap.parse_args()

    kroot = Path(args.kernel_root).resolve()

    if args.mode == "ksu":
        if not args.ksu_dir or not args.susfs_dir:
            raise ValueError("--ksu-dir and --susfs-dir are required for --mode ksu")
        ksu_dir = Path(args.ksu_dir).resolve()
        susfs_dir = Path(args.susfs_dir).resolve()

        # 1. Symlink KernelSU into drivers/kernelsu & hook drivers/{Kconfig,Makefile}
        drv_ksu = kroot / "drivers" / "kernelsu"
        if drv_ksu.is_symlink() or drv_ksu.exists():
            if drv_ksu.is_symlink():
                drv_ksu.unlink()
            else:
                shutil.rmtree(drv_ksu)
        rel_target = os.path.relpath(ksu_dir / "kernel", kroot / "drivers")
        drv_ksu.symlink_to(rel_target)
        print(f"  [SYMLINK] drivers/kernelsu -> {rel_target}")

        dk = kroot / "drivers" / "Kconfig"
        if 'source "drivers/kernelsu/Kconfig"' not in dk.read_text(encoding="utf-8", errors="replace"):
            patch_file_once(dk, "\nendmenu", '\nsource "drivers/kernelsu/Kconfig"\nendmenu', mode="replace")
        dm = kroot / "drivers" / "Makefile"
        if "kernelsu/" not in dm.read_text(encoding="utf-8", errors="replace"):
            dm.write_text(dm.read_text(encoding="utf-8", errors="replace").rstrip() + "\nobj-$(CONFIG_KSU) += kernelsu/\n", encoding="utf-8", newline="\n")

        # 2. Copy SUSFS 4.9 kernel files
        for sub in ("fs", "include/linux"):
            src_sub = susfs_dir / "kernel_patches" / sub
            dst_sub = kroot / sub
            for f in src_sub.iterdir():
                if f.is_file():
                    shutil.copy2(f, dst_sub / f.name)
                    print(f"  [COPY] {sub}/{f.name}")

        # 3. Patch KernelSU with 10_enable_susfs_for_ksu.patch
        p10 = susfs_dir / "kernel_patches" / "KernelSU" / "10_enable_susfs_for_ksu.patch"
        r10 = run(["patch", "-p1", "--forward", "--fuzz=3", "-i", str(p10)], cwd=ksu_dir, check=False)
        rejs10 = list(ksu_dir.rglob("*.rej"))
        if r10.returncode != 0 or rejs10:
            for rej in rejs10:
                print(f"--- KSU REJECT: {rej} ---\n" + rej.read_text(errors="replace"), file=sys.stderr)
            raise RuntimeError(f"10_enable_susfs_for_ksu.patch failed (rc={r10.returncode}, rejs={len(rejs10)})")
        print("  [OK] 10_enable_susfs_for_ksu.patch applied cleanly!")

        # 4. Patch KernelSU for non-kprobe 4.9 + headless ADB uid 2000 grant
        patch_ksu_for_phonebox_and_49(ksu_dir, os.environ.get("BENCH_PKG", "").strip())

        # 5. Apply 50_add_susfs_in_kernel-4.9.patch to kernel tree
        p50 = susfs_dir / "kernel_patches" / "50_add_susfs_in_kernel-4.9.patch"
        apply_susfs_kernel_patch(kroot, p50)

        # 6. Backport path_umount & add 6 manual KSU hooks
        add_path_umount_backport(kroot)
        add_manual_ksu_hooks(kroot)

    # 7. SELinux policy oracle normalizer (both magisk and ksu variants)
    patch_selinux_oracle_normalizer(kroot)

    # 8. Clean setlocalversion + ikconfig Makefile + defconfig
    sanitize_build_scripts(kroot, args.localversion)
    configure_defconfig_and_stock_ikconfig(kroot, args.defconfig, args.localversion, mode=args.mode)

    print(f"=== APPLY_COMPLETE (mode={args.mode}) ===")


if __name__ == "__main__":
    main()
