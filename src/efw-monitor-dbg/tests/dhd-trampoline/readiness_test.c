// SPDX-License-Identifier: GPL-2.0
/* Host test for the real readiness functions extracted from the module. */
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>

#define DRV "readiness_test"
static void test_log(const char *fmt, ...) { (void)fmt; }
#define pr_info(...) test_log(__VA_ARGS__)
#define pr_err(...) test_log(__VA_ARGS__)
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define DHD_HOOK_RELEASE 5
#define MODULE_STATE_COMING 1
#define MODULE_STATE_LIVE 2
#define MODULE_STATE_GOING 3
#define NOTIFY_DONE 0
#define PCI_D0 0

struct notifier_block { int unused; };
struct kernel_param { int unused; };
struct module { int unused; };
struct pci_dev { int enabled; int current_state; };
typedef int spinlock_t;
typedef int mutex_t;

struct tracer {
	struct pci_dev *pdev;
	spinlock_t gate;
	bool running;
	bool fw_loaded;
	bool target_downloaded;
	bool live;
	bool failed;
};

static struct tracer state;
static struct tracer *t = &state;
static struct module *dhd_mod;
static int closed_by = -1;
static bool read_allow;
static bool dhd = true;
static unsigned int start_delay_ms;
static mutex_t hooks_lock;
static struct module test_module;
#define THIS_MODULE (&test_module)

static const char * const dhd_hooks[] = {
	"dhd_bus_download_firmware", "pcie_watchdog_reset", "si_core_reset",
	"si_core_disable", "dhdpcie_free_irq", "dhdpcie_bus_release",
	"dhd_bus_release_dongle", "dhdpcie_bus_release_dongle",
};

static void (*dhd_perim_lock_fn)(void *dhd);
static void (*dhd_perim_unlock_fn)(void *dhd);

#define spin_lock_irqsave(lock, flags) do { (void)(lock); (flags) = 0; } while (0)
#define spin_unlock_irqrestore(lock, flags) do { (void)(lock); (void)(flags); } while (0)
#define mutex_lock(lock) do { (void)(lock); } while (0)
#define mutex_unlock(lock) do { (void)(lock); } while (0)
#define msleep(ms) do { (void)(ms); } while (0)
#define pci_is_enabled(pdev) ((pdev)->enabled)
#define module_put(mod) do { (void)(mod); } while (0)

static void dhd_patch(struct module *mod)
{
	dhd_mod = mod;
}

static int strtobool(const char *val, bool *enable)
{
	if (!strcmp(val, "1") || !strcmp(val, "Y")) {
		*enable = true;
		return 0;
	}
	if (!strcmp(val, "0") || !strcmp(val, "N")) {
		*enable = false;
		return 0;
	}
	return -EINVAL;
}

#include "readiness_snippet.h"

#define CHECK(cond) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL %s:%d: %s\n", __func__, __LINE__, #cond); \
		return 1; \
	} \
} while (0)

static struct pci_dev target;
static struct pci_dev other;
static void *target_bus[2];
static void *other_bus[2];

static int fresh(void)
{
	memset(&state, 0, sizeof(state));
	target.enabled = 1;
	target.current_state = PCI_D0;
	other.enabled = 1;
	other.current_state = PCI_D0;
	state.pdev = &target;
	target_bus[0] = (void *)1;
	target_bus[1] = &target;
	other_bus[0] = (void *)2;
	other_bus[1] = &other;
	dhd_mod = NULL;
	closed_by = -1;
	read_allow = false;
	dhd = true;
	start_delay_ms = 0;
	CHECK(dhd_module_event(NULL, MODULE_STATE_COMING, &test_module) == NOTIFY_DONE);
	CHECK(dhd_mod == &test_module);
	return 0;
}

static int live(void)
{
	return dhd_module_event(NULL, MODULE_STATE_LIVE, &test_module);
}

static int allow(void)
{
	return read_allow_set("1", NULL);
}

static int multi_radio_live_then_reset(void)
{
	CHECK(fresh() == 0);
	dhd_started(0, target_bus);
	CHECK(state.fw_loaded && state.target_downloaded && !state.failed);

	/* The observed A20 order: two other radios reset and download afterward. */
	dhd_reset(2);
	CHECK(!state.fw_loaded && state.target_downloaded);
	dhd_started(0, other_bus);
	CHECK(!state.fw_loaded && state.target_downloaded);
	dhd_reset(2);
	dhd_started(0, other_bus);
	CHECK(!state.fw_loaded && state.target_downloaded);

	CHECK(live() == NOTIFY_DONE);
	CHECK(state.live && state.fw_loaded && state.target_downloaded);
	CHECK(!state.failed && !read_allow && !state.running);
	CHECK(allow() == 0);
	CHECK(read_allow && state.running);

	/* A later reset, even from another radio, conservatively revokes access. */
	dhd_reset(2);
	CHECK(!state.fw_loaded && !read_allow && !state.running);
	CHECK(allow() == -EPERM);
	CHECK(!read_allow && !state.running);
	puts("PASS: three-radio probe restores readiness at LIVE; later reset revokes it");
	return 0;
}

static int failed_selected_probe_stays_closed(void)
{
	CHECK(fresh() == 0);
	dhd_started(0, target_bus);
	dhd_reset(DHD_HOOK_RELEASE);
	CHECK(!state.live && state.failed && !state.fw_loaded);
	CHECK(live() == NOTIFY_DONE);
	CHECK(state.live && state.failed && !state.fw_loaded);
	CHECK(!read_allow && !state.running);
	CHECK(allow() == -EPERM);
	puts("PASS: failed selected-radio probe cannot become ready at LIVE");
	return 0;
}

static int no_selected_download_stays_closed(void)
{
	CHECK(fresh() == 0);
	dhd_started(0, other_bus);
	CHECK(!state.fw_loaded && !state.target_downloaded);
	CHECK(live() == NOTIFY_DONE);
	CHECK(state.live && !state.fw_loaded && !state.failed);
	CHECK(allow() == -EPERM);
	puts("PASS: other-radio downloads alone do not establish readiness");
	return 0;
}

static int failed_selected_download_stays_closed(void)
{
	CHECK(fresh() == 0);
	dhd_started(-5, target_bus);
	CHECK(!state.fw_loaded && !state.target_downloaded);
	CHECK(live() == NOTIFY_DONE);
	CHECK(!state.fw_loaded && !state.target_downloaded);
	CHECK(allow() == -EPERM);
	puts("PASS: failed selected-radio download does not establish readiness");
	return 0;
}

static int post_live_release_and_redownload(void)
{
	CHECK(fresh() == 0);
	dhd_started(0, target_bus);
	CHECK(live() == NOTIFY_DONE);
	CHECK(state.fw_loaded && !state.running);

	/* Releases after LIVE revoke readiness but do not synthesize probe failure. */
	dhd_reset(DHD_HOOK_RELEASE);
	CHECK(state.live && !state.failed && !state.fw_loaded);
	CHECK(allow() == -EPERM);

	/* A new selected-radio success permits a fresh external health validation. */
	dhd_started(0, target_bus);
	CHECK(state.fw_loaded && !read_allow && !state.running);
	CHECK(allow() == 0);
	CHECK(read_allow && state.running);
	puts("PASS: post-LIVE release revokes; selected redownload requires new enable");
	return 0;
}

static int going_clears_all_readiness(void)
{
	CHECK(fresh() == 0);
	dhd_started(0, target_bus);
	CHECK(live() == NOTIFY_DONE);
	CHECK(allow() == 0);
	CHECK(dhd_module_event(NULL, MODULE_STATE_GOING, &test_module) == NOTIFY_DONE);
	CHECK(!dhd_mod && !state.live && !state.fw_loaded);
	CHECK(!state.target_downloaded && !state.failed);
	CHECK(!read_allow && !state.running);
	CHECK(allow() == -EPERM);
	puts("PASS: MODULE_STATE_GOING clears readiness and closes the gate");
	return 0;
}

int main(void)
{
	if (multi_radio_live_then_reset() ||
	    failed_selected_probe_stays_closed() ||
	    no_selected_download_stays_closed() ||
	    failed_selected_download_stays_closed() ||
	    post_live_release_and_redownload() ||
	    going_clears_all_readiness())
		return 1;
	puts("OK: all readiness tests passed using extracted module C");
	return 0;
}
