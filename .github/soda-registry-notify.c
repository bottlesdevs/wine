#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0602
#endif
#include <windows.h>
#include <stdio.h>
#include <string.h>

typedef LONG (WINAPI *notify_change_key)(HANDLE key, HANDLE event, void *apc, void *context, void *status,
                                         ULONG filter, BOOLEAN subtree, void *buffer, ULONG length, BOOLEAN async);

static notify_change_key original;
static void *observed_status;
static BOOLEAN observed_async;

static LONG WINAPI observe_notify(HANDLE key, HANDLE event, void *apc, void *context, void *status,
                                  ULONG filter, BOOLEAN subtree, void *buffer, ULONG length, BOOLEAN async)
{
    observed_status = status;
    observed_async = async;
    return original(key, event, apc, context, status, filter, subtree, buffer, length, async);
}

static ULONG_PTR *find_import(BYTE *base, const char *name)
{
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + ((const IMAGE_DOS_HEADER *)base)->e_lfanew);
    const IMAGE_DATA_DIRECTORY *directory = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    const IMAGE_IMPORT_DESCRIPTOR *import;

    if (!directory->VirtualAddress) return NULL;
    for (import = (const IMAGE_IMPORT_DESCRIPTOR *)(base + directory->VirtualAddress); import->Name; import++)
    {
        const IMAGE_THUNK_DATA *names;
        ULONG_PTR *addresses = (ULONG_PTR *)(base + import->FirstThunk);
        if (_stricmp((const char *)(base + import->Name), "ntdll.dll") || !import->OriginalFirstThunk) continue;
        for (names = (const IMAGE_THUNK_DATA *)(base + import->OriginalFirstThunk); names->u1.AddressOfData; names++, addresses++)
        {
            if (IMAGE_SNAP_BY_ORDINAL(names->u1.Ordinal)) continue;
            if (!strcmp((const char *)((const IMAGE_IMPORT_BY_NAME *)(base + names->u1.AddressOfData))->Name, name))
                return addresses;
        }
    }
    return NULL;
}

int main(void)
{
    static const WCHAR path[] = L"Software\\SodaRegistryNotify";
    ULONG_PTR low, high, address, *slot;
    DWORD protect, value = 1;
    HANDLE event;
    HKEY key;
    LSTATUS result;
    int failures = 0;

    slot = find_import((BYTE *)GetModuleHandleW(L"kernelbase.dll"), "NtNotifyChangeKey");
    if (!slot || !VirtualProtect(slot, sizeof(*slot), PAGE_READWRITE, &protect))
    {
        printf("registry-notify:import %lu\n", GetLastError());
        return 1;
    }
    original = (notify_change_key)*slot;
    *slot = (ULONG_PTR)observe_notify;

    result = RegCreateKeyExW(HKEY_CURRENT_USER, path, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &key, NULL);
    event = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (result || !event)
    {
        printf("registry-notify:setup %ld\n", (long)result);
        return 1;
    }

    result = RegNotifyChangeKeyValue(key, TRUE, REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET, event, TRUE);
    GetCurrentThreadStackLimits(&low, &high);
    address = (ULONG_PTR)observed_status;
    if (result || !observed_async || !address)
    {
        printf("registry-notify:call %ld\n", (long)result);
        failures++;
    }
    if (address >= low && address < high)
    {
        printf("registry-notify:status on the caller stack\n");
        failures++;
    }
    if (WaitForSingleObject(event, 0) != WAIT_TIMEOUT)
    {
        printf("registry-notify:signaled early\n");
        failures++;
    }
    result = RegSetValueExW(key, L"value", 0, REG_DWORD, (const BYTE *)&value, sizeof(value));
    if (result || WaitForSingleObject(event, 5000) != WAIT_OBJECT_0)
    {
        printf("registry-notify:not signaled %ld\n", (long)result);
        failures++;
    }

    *slot = (ULONG_PTR)original;
    VirtualProtect(slot, sizeof(*slot), protect, &protect);
    RegCloseKey(key);
    RegDeleteKeyW(HKEY_CURRENT_USER, path);
    CloseHandle(event);
    if (!failures) printf("registry-notify:ok\n");
    return failures;
}
