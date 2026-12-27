/*
 * ILockBytes::Flush must not be called for a file that is read-only or that is no compound file.
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 */

#define COBJMACROS
#define CONST_VTABLE
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <stdio.h>

static LONG checks, failures;

#define check(condition) do { \
    ++checks; \
    if (!(condition)) { ++failures; printf("FAIL line %d: %s\n", __LINE__, #condition); } \
} while (0)

struct bytes
{
    ILockBytes ILockBytes_iface;
    LONG ref;
    BYTE data[65536];
    ULONG size;
    LONG flushes;
    LONG writes;
};

static struct bytes *impl(ILockBytes *iface)
{
    return CONTAINING_RECORD(iface, struct bytes, ILockBytes_iface);
}

static HRESULT WINAPI bytes_QueryInterface(ILockBytes *iface, REFIID iid, void **out)
{
    if (!IsEqualGUID(iid, &IID_IUnknown) && !IsEqualGUID(iid, &IID_ILockBytes))
    {
        *out = NULL;
        return E_NOINTERFACE;
    }
    *out = iface;
    ILockBytes_AddRef(iface);
    return S_OK;
}

static ULONG WINAPI bytes_AddRef(ILockBytes *iface)
{
    return InterlockedIncrement(&impl(iface)->ref);
}

static ULONG WINAPI bytes_Release(ILockBytes *iface)
{
    return InterlockedDecrement(&impl(iface)->ref);
}

static HRESULT WINAPI bytes_ReadAt(ILockBytes *iface, ULARGE_INTEGER offset, void *buffer, ULONG count, ULONG *read)
{
    struct bytes *bytes = impl(iface);
    ULONG done = 0;

    if (offset.QuadPart < bytes->size) done = min(count, bytes->size - offset.u.LowPart);
    memcpy(buffer, bytes->data + offset.u.LowPart, done);
    if (read) *read = done;
    return S_OK;
}

static HRESULT WINAPI bytes_WriteAt(ILockBytes *iface, ULARGE_INTEGER offset, const void *buffer, ULONG count,
                                    ULONG *written)
{
    struct bytes *bytes = impl(iface);

    if (written) *written = 0;
    if (offset.QuadPart + count > sizeof(bytes->data)) return STG_E_MEDIUMFULL;
    memcpy(bytes->data + offset.u.LowPart, buffer, count);
    bytes->size = max(bytes->size, offset.u.LowPart + count);
    ++bytes->writes;
    if (written) *written = count;
    return S_OK;
}

static HRESULT WINAPI bytes_Flush(ILockBytes *iface)
{
    ++impl(iface)->flushes;
    return S_OK;
}

static HRESULT WINAPI bytes_SetSize(ILockBytes *iface, ULARGE_INTEGER size)
{
    struct bytes *bytes = impl(iface);

    if (size.QuadPart > sizeof(bytes->data)) return STG_E_MEDIUMFULL;
    if (size.u.LowPart > bytes->size) memset(bytes->data + bytes->size, 0, size.u.LowPart - bytes->size);
    bytes->size = size.u.LowPart;
    return S_OK;
}

static HRESULT WINAPI bytes_LockRegion(ILockBytes *iface, ULARGE_INTEGER offset, ULARGE_INTEGER count, DWORD type)
{
    return S_OK;
}

static HRESULT WINAPI bytes_UnlockRegion(ILockBytes *iface, ULARGE_INTEGER offset, ULARGE_INTEGER count, DWORD type)
{
    return S_OK;
}

static HRESULT WINAPI bytes_Stat(ILockBytes *iface, STATSTG *stat, DWORD flags)
{
    memset(stat, 0, sizeof(*stat));
    stat->type = STGTY_LOCKBYTES;
    stat->cbSize.QuadPart = impl(iface)->size;
    return S_OK;
}

static const ILockBytesVtbl bytes_vtbl =
{
    bytes_QueryInterface,
    bytes_AddRef,
    bytes_Release,
    bytes_ReadAt,
    bytes_WriteAt,
    bytes_Flush,
    bytes_SetSize,
    bytes_LockRegion,
    bytes_UnlockRegion,
    bytes_Stat
};

static struct bytes bytes = {.ILockBytes_iface = {&bytes_vtbl}, .ref = 1};
static BYTE before[sizeof(bytes.data)];

static HRESULT open_storage(DWORD mode, IStorage **storage)
{
    *storage = NULL;
    bytes.flushes = bytes.writes = 0;
    return StgOpenStorageOnILockBytes(&bytes.ILockBytes_iface, NULL, mode, NULL, 0, storage);
}

static void test_other_file(DWORD mode)
{
    IStorage *storage;

    /* the start of a zip file, like every modern Office document */
    memset(bytes.data, 'x', 4096);
    memcpy(bytes.data, "PK\3\4", 4);
    bytes.size = 4096;
    memcpy(before, bytes.data, bytes.size);

    check(FAILED(open_storage(mode, &storage)));
    check(!storage);
    check(!bytes.flushes);
    check(!bytes.writes);
    check(bytes.ref == 1);
    check(bytes.size == 4096 && !memcmp(before, bytes.data, bytes.size));
}

static void check_contents(const char *expected)
{
    IStorage *storage;
    IStream *stream;
    char buffer[16];
    ULONG read;

    check(open_storage(STGM_READ | STGM_SHARE_EXCLUSIVE, &storage) == S_OK);
    if (!storage) return;
    check(IStorage_OpenStream(storage, L"text", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stream) == S_OK);
    check(IStream_Read(stream, buffer, sizeof(buffer), &read) == S_OK);
    check(read == strlen(expected) && !memcmp(buffer, expected, read));
    IStream_Release(stream);
    IStorage_Release(storage);
    check(!bytes.flushes);
    check(!bytes.writes);
    check(bytes.ref == 1);
}

static void test_compound_file(void)
{
    const DWORD write = STGM_READWRITE | STGM_SHARE_EXCLUSIVE;
    IStorage *storage;
    IStream *stream;

    bytes.size = bytes.flushes = 0;
    check(StgCreateDocfileOnILockBytes(&bytes.ILockBytes_iface, STGM_CREATE | write, 0, &storage) == S_OK);
    check(IStorage_CreateStream(storage, L"text", STGM_CREATE | write, 0, 0, &stream) == S_OK);
    check(IStream_Write(stream, "first", 5, NULL) == S_OK);
    IStream_Release(stream);
    IStorage_Release(storage);
    check(bytes.flushes > 0);
    check(bytes.ref == 1);
    check_contents("first");

    check(open_storage(write, &storage) == S_OK);
    check(IStorage_OpenStream(storage, L"text", NULL, write, 0, &stream) == S_OK);
    check(IStream_Write(stream, "again", 5, NULL) == S_OK);
    IStream_Release(stream);
    bytes.flushes = 0;
    IStorage_Release(storage);
    check(bytes.flushes > 0);
    check(bytes.ref == 1);
    check_contents("again");
}

int main(void)
{
    CoInitialize(NULL);
    test_other_file(STGM_READ | STGM_SHARE_EXCLUSIVE);
    test_other_file(STGM_READWRITE | STGM_SHARE_EXCLUSIVE);
    test_compound_file();
    CoUninitialize();
    printf("STORAGE_FLUSH_RESULT checks=%ld failures=%ld\n", checks, failures);
    return !!failures;
}
