// SPDX-License-Identifier: GPL-2.0
/*
 * pcsamp: where the CPUs spend their time, on a kernel without perf.
 *
 * A pinned timer on each CPU notes the interrupted PC and LR, the task and
 * the context.
 *   echo N > /sys/kernel/debug/pcsamp/ctl    N seconds of samples from now, 0 stops
 *   cat /sys/kernel/debug/pcsamp/samples     struct pcsamp, max of each CPU in turn, unused ones 0
 * What runs with interrupts off is counted where it turns them on again.
 */
#include <linux/cpu.h>
#include <linux/debugfs.h>
#include <linux/hrtimer.h>
#include <linux/module.h>
#include <linux/version.h>
#include <linux/mutex.h>
#include <linux/sched.h>
#include <linux/smp.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <asm/irq_regs.h>
#include <asm/ptrace.h>

static unsigned int hz = 1993;
module_param(hz, uint, 0444);
MODULE_PARM_DESC(hz, "samples a second on each CPU");
static unsigned int secs = 10;
module_param(secs, uint, 0444);
MODULE_PARM_DESC(secs, "the longest run, for the buffers");

enum { CTX_TASK, CTX_SOFTIRQ, CTX_USER, CTX_NONE };

struct pcsamp {
	u32 pc;
	u32 lr;
	u16 pid;
	u8 cpu;
	u8 ctx;		/* CTX_*, + 0x80 in all that are used */
};

struct pcsamp_cpu {
	struct hrtimer timer;
	struct pcsamp *buf;
	unsigned int n, max;
};

static DEFINE_PER_CPU(struct pcsamp_cpu, cpus);
static DEFINE_MUTEX(lock);
static struct pcsamp *all;
static unsigned int per_cpu_max;
static size_t bytes;
static struct dentry *dir;

static enum hrtimer_restart pcsamp_tick(struct hrtimer *timer)
{
	struct pcsamp_cpu *c = container_of(timer, struct pcsamp_cpu, timer);
	struct pt_regs *regs = get_irq_regs();
	struct pcsamp *s;

	if (c->n >= READ_ONCE(c->max))
		return HRTIMER_NORESTART;
	s = &c->buf[c->n];
	s->pid = current->pid;
	s->cpu = raw_smp_processor_id();
	if (!regs) {
		s->ctx = 0x80 | CTX_NONE;
	} else {
		s->pc = instruction_pointer(regs);
		s->lr = regs->ARM_lr;
		s->ctx = 0x80 | (user_mode(regs) ? CTX_USER :
				 in_serving_softirq() ? CTX_SOFTIRQ : CTX_TASK);
	}
	WRITE_ONCE(c->n, c->n + 1);
	hrtimer_forward_now(timer, ns_to_ktime(NSEC_PER_SEC / hz));
	return HRTIMER_RESTART;
}

static void pcsamp_start(void *data)
{
	struct pcsamp_cpu *c = this_cpu_ptr(&cpus);

	hrtimer_start(&c->timer, ns_to_ktime(NSEC_PER_SEC / hz),
		      HRTIMER_MODE_REL_PINNED_HARD);
}

static void pcsamp_stop(void)
{
	unsigned int cpu;

	for_each_possible_cpu(cpu)
		hrtimer_cancel(&per_cpu(cpus, cpu).timer);
}

static ssize_t pcsamp_ctl(struct file *file, const char __user *ubuf,
			  size_t len, loff_t *pos)
{
	unsigned int cpu, n;
	int err;

	err = kstrtouint_from_user(ubuf, len, 0, &n);
	if (err)
		return err;
	mutex_lock(&lock);
	pcsamp_stop();
	if (n) {
		memset(all, 0, bytes);
		for_each_possible_cpu(cpu) {
			per_cpu(cpus, cpu).n = 0;
			per_cpu(cpus, cpu).max = n < secs ? n * hz : per_cpu_max;
		}
		on_each_cpu(pcsamp_start, NULL, 1);
	}
	mutex_unlock(&lock);
	return len;
}

static const struct file_operations ctl_fops = {
	.owner = THIS_MODULE,
	.write = pcsamp_ctl,
};

static ssize_t pcsamp_read(struct file *file, char __user *ubuf, size_t len,
			   loff_t *pos)
{
	return simple_read_from_buffer(ubuf, len, pos, all, bytes);
}

static const struct file_operations samples_fops = {
	.owner = THIS_MODULE,
	.read = pcsamp_read,
	.llseek = default_llseek,
};

static int __init pcsamp_init(void)
{
	unsigned int cpu, i = 0;

	if (!hz || hz > 20000 || !secs || secs > 60)
		return -EINVAL;
	per_cpu_max = hz * secs;
	bytes = array3_size(num_possible_cpus(), per_cpu_max, sizeof(*all));
	all = vzalloc(bytes);
	if (!all)
		return -ENOMEM;
	for_each_possible_cpu(cpu) {
		struct pcsamp_cpu *c = &per_cpu(cpus, cpu);

		c->buf = all + per_cpu_max * i++;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
		hrtimer_setup(&c->timer, pcsamp_tick, CLOCK_MONOTONIC,
			      HRTIMER_MODE_REL_PINNED_HARD);
#else
		hrtimer_init(&c->timer, CLOCK_MONOTONIC,
			     HRTIMER_MODE_REL_PINNED_HARD);
		c->timer.function = pcsamp_tick;
#endif
	}
	dir = debugfs_create_dir("pcsamp", NULL);
	debugfs_create_file("ctl", 0200, dir, NULL, &ctl_fops);
	debugfs_create_file("samples", 0400, dir, NULL, &samples_fops);
	return 0;
}
module_init(pcsamp_init);

static void __exit pcsamp_exit(void)
{
	debugfs_remove(dir);
	pcsamp_stop();
	vfree(all);
}
module_exit(pcsamp_exit);

MODULE_DESCRIPTION("PC samples of all CPUs");
MODULE_LICENSE("GPL");
