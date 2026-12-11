/* SPDX-License-Identifier: GPL-2.0 */
/* What the modules use of kernels after 4.4, for 4.4. */
#ifndef EFW_COMPAT_H
#define EFW_COMPAT_H

#include <linux/version.h>
#include <linux/fs.h>
#include <linux/seq_file.h>

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 2, 0)
#define stream_open nonseekable_open
#endif

#ifndef DEFINE_SHOW_ATTRIBUTE
#define DEFINE_SHOW_ATTRIBUTE(__name)					\
static int __name ## _open(struct inode *inode, struct file *file)	\
{									\
	return single_open(file, __name ## _show, inode->i_private);	\
}									\
static const struct file_operations __name ## _fops = {			\
	.owner		= THIS_MODULE,					\
	.open		= __name ## _open,				\
	.read		= seq_read,					\
	.llseek		= seq_lseek,					\
	.release	= single_release,				\
}
#endif

#endif
