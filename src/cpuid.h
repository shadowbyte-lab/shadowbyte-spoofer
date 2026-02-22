#ifndef CPUID_H
#define CPUID_H

#include <efi.h>
#include <efilib.h>

/**
 * CPUID Spoofing Module
 * 
 * Modifies CPU identification information returned by CPUID instruction.
 * This prevents anti-cheat systems from fingerprinting CPUs via unique
 * identifiers, serial numbers, and microcode versions.
 *
 * CPUID leaves that reveal unique identifiers:
 *  - Leaf 0x00000001: Processor signature (Family/Model/Stepping)
 *  - Leaf 0x00000002: Cache descriptors
 *  - Leaf 0x00000003: Processor serial number (Pentium III era, rare)
 *  - Leaf 0x00000004: Cache topology and partitioning
 *  - Leaf 0x00000007: Extended features (SGX, etc)
 *  - Leaf 0x80000002-4: Processor brand string
 *  - Leaf 0x80000008: Address size information
 *
 * Why this matters for Vanguard:
 *  - CPU serial numbers are unique per-chip identifiers
 *  - Microcode version changes with BIOS updates
 *  - Cache topology differs between CPU batches
 *  - Feature bits reveal exact CPU model
 *  - Combined with SMBIOS, creates strong fingerprint
 *
 * Our approach:
 *  - Read real CPUID values at boot time
 *  - Randomize identifying fields
 *  - Store spoofed values in memory
 *  - Provide wrapper function for OS to use
 *
 * Limitations:
 *  - Cannot hook CPUID instruction directly (requires hypervisor)
 *  - Can only spoof CPUID reads during UEFI phase
 *  - OS can still execute CPUID directly after boot
 *  - Complementary to SMBIOS CPU spoofing
 */

/**
 * spoof_cpuid - Initialize CPUID spoofing
 * @ImageHandle: Current image handle
 * @SystemTable: EFI System Table
 *
 * Reads current CPUID values, generates spoofed variants,
 * and stores them for later use. Also modifies SMBIOS Type 4
 * to match spoofed CPUID.
 */
void spoof_cpuid(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable);

/**
 * collect_cpuid - Debug tool to dump CPU information
 * @ImageHandle: Current image handle
 * @SystemTable: EFI System Table
 *
 * Displays current CPUID values including vendor, model,
 * features, and cache topology. Useful for debugging.
 */
void collect_cpuid(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable);

#endif /* CPUID_H */