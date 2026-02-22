#ifndef ANTIVM_H
#define ANTIVM_H

#include <efi.h>
#include <efilib.h>

/**
 * Anti-VM Detection Module
 * 
 * Detects if the spoofer is running inside a virtual machine.
 * This is critical to avoid dual-detection scenarios where
 * anti-cheat systems detect both:
 *  1. Hardware spoofing attempt
 *  2. Virtualization signatures
 *
 * Detection methods:
 *  - SMBIOS string analysis (QEMU, VirtualBox, VMware, Bochs)
 *  - CPUID hypervisor bit (leaf 0x1, ECX bit 31)
 *  - CPUID vendor strings (leaf 0x40000000)
 *
 * Supported VMs:
 *  - QEMU/KVM
 *  - VirtualBox
 *  - VMware
 *  - Hyper-V
 *  - Parallels
 */

/* VM Detection Result */
typedef enum {
    VM_NONE = 0,        /* Bare metal hardware */
    VM_QEMU,            /* QEMU/KVM */
    VM_VIRTUALBOX,      /* Oracle VirtualBox */
    VM_VMWARE,          /* VMware Workstation/ESXi */
    VM_HYPERV,          /* Microsoft Hyper-V */
    VM_PARALLELS,       /* Parallels Desktop */
    VM_UNKNOWN          /* Unknown hypervisor detected */
} VM_TYPE;

/**
 * detect_virtualization - Detect if running in a VM
 *
 * Performs multi-stage VM detection:
 *  1. SMBIOS string analysis
 *  2. CPUID hypervisor bit check
 *  3. CPUID vendor string identification
 *
 * Returns: VM_TYPE enum indicating virtualization state
 */
VM_TYPE detect_virtualization(EFI_SYSTEM_TABLE *SystemTable);

/**
 * get_vm_name - Get human-readable VM name
 * @type: VM_TYPE enum
 *
 * Returns: String representation of VM type
 */
const CHAR16 *get_vm_name(VM_TYPE type);

/**
 * show_vm_warning - Display VM detection warning
 * @type: Detected VM type
 *
 * Shows prominent warning about dual-detection risks.
 */
void show_vm_warning(VM_TYPE type, EFI_SYSTEM_TABLE *SystemTable);

#endif