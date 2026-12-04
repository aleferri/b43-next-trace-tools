/* SPDX-License-Identifier: GPL-2.0 */
#ifndef EFW_PCI_H
#define EFW_PCI_H

#include <linux/pci.h>

#define EFW_BCM_VENDOR	0x14e4

/* The next Broadcom network device after @from, as pci_get_device iterates:
 * the reference on @from is dropped, the one on the result is taken. */
static inline struct pci_dev *efw_next_bcm(struct pci_dev *from)
{
	struct pci_dev *p = from;

	while ((p = pci_get_device(EFW_BCM_VENDOR, PCI_ANY_ID, p)) != NULL)
		if ((p->class >> 16) == PCI_BASE_CLASS_NETWORK)
			return p;
	return NULL;
}

#endif
