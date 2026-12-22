// language: C++17, target: Windows 11 x86, MSVC
#pragma once
#include <cstdint>
#include <string>

struct hwid_profile {
    uint32_t volume_serial_c;      // GetVolumeInformation
    uint8_t  mac_primary[6];       // GetAdaptersInfo / GetAdaptersAddresses
    char     machine_guid[37];     // "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
    char     hwprofile_guid[39];   // "{xxxxxxxx-...}"
    char     computer_name[16];    // NetBIOS name len
    char     product_id[24];       // "xxxxx-xxxxx-xxxxx-xxxxx"
    char     baseboard_serial[32];
    char     bios_serial[32];
    char     system_uuid[16];      // raw bytes for SMBIOS type 1
    char     disk_serial[32];
    char     processor_id[17];     // 16 hex chars + null
};

// Derive a full profile deterministically from a seed string (profile name).
void derive_hwid_profile(const std::string& seed, hwid_profile& out);
