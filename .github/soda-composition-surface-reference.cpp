#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <string.h>

struct counting_bytes : ILockBytes
{
    ILockBytes *inner;
    LONG ref = 1;
    int flushes = 0, reads = 0, writes = 0, sizes = 0;
    explicit counting_bytes( ILockBytes *bytes ) : inner( bytes ) {}
    virtual ~counting_bytes() = default;
    HRESULT STDMETHODCALLTYPE QueryInterface( REFIID iid, void **out ) override
    {
        if (iid == IID_IUnknown || iid == IID_ILockBytes) { *out = this; AddRef(); return S_OK; }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++ref; }
    ULONG STDMETHODCALLTYPE Release() override { return --ref; }
    HRESULT STDMETHODCALLTYPE ReadAt( ULARGE_INTEGER o, void *p, ULONG n, ULONG *d ) override { ++reads; return inner->ReadAt( o, p, n, d ); }
    HRESULT STDMETHODCALLTYPE WriteAt( ULARGE_INTEGER o, const void *p, ULONG n, ULONG *d ) override { ++writes; return inner->WriteAt( o, p, n, d ); }
    HRESULT STDMETHODCALLTYPE Flush() override { ++flushes; return inner->Flush(); }
    HRESULT STDMETHODCALLTYPE SetSize( ULARGE_INTEGER s ) override { ++sizes; return inner->SetSize( s ); }
    HRESULT STDMETHODCALLTYPE LockRegion( ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t ) override { return inner->LockRegion( o, c, t ); }
    HRESULT STDMETHODCALLTYPE UnlockRegion( ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t ) override { return inner->UnlockRegion( o, c, t ); }
    HRESULT STDMETHODCALLTYPE Stat( STATSTG *s, DWORD f ) override { return inner->Stat( s, f ); }
};

static void run( const char *name, ILockBytes *bytes, DWORD mode, const char *mode_name, bool commit )
{
    counting_bytes counter( bytes );
    IStorage *storage = nullptr;
    HRESULT hr = StgOpenStorageOnILockBytes( &counter, nullptr, mode, nullptr, 0, &storage );
    int opened = counter.flushes, committed = 0;
    if (storage)
    {
        if (commit) storage->Commit( STGC_DEFAULT );
        committed = counter.flushes - opened;
        storage->Release();
    }
    printf( "%s %s commit=%d hr=%08lx flush open=%d commit=%d release=%d reads=%d writes=%d sizes=%d ref=%ld\n",
            name, mode_name, commit, hr, opened, committed, counter.flushes - opened - committed,
            counter.reads, counter.writes, counter.sizes, counter.ref );
    fflush( stdout );
}

int main()
{
    ILockBytes *zip, *compound;
    IStorage *storage;
    IStream *stream;
    char data[2048];
    ULONG done;
    ULARGE_INTEGER zero = {};

    CoInitialize( nullptr );
    memset( data, 0x55, sizeof(data) );
    memcpy( data, "PK\3\4", 4 );
    CreateILockBytesOnHGlobal( nullptr, TRUE, &zip );
    zip->WriteAt( zero, data, sizeof(data), &done );
    CreateILockBytesOnHGlobal( nullptr, TRUE, &compound );
    StgCreateDocfileOnILockBytes( compound, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &storage );
    storage->CreateStream( L"text", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stream );
    stream->Write( data, sizeof(data), &done );
    stream->Release();
    storage->Commit( STGC_DEFAULT );
    storage->Release();

    static const struct { DWORD mode; const char *name; } modes[] =
    {
        {STGM_READ | STGM_SHARE_EXCLUSIVE, "read-exclusive"},
        {STGM_READ | STGM_SHARE_DENY_WRITE, "read-denywrite"},
        {STGM_READ | STGM_SHARE_DENY_WRITE | STGM_TRANSACTED, "read-transacted"},
        {STGM_READWRITE | STGM_SHARE_EXCLUSIVE, "write-exclusive"},
        {STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_TRANSACTED, "write-transacted"},
    };
    for (auto const &mode : modes)
    {
        run( "zip", zip, mode.mode, mode.name, false );
        run( "compound", compound, mode.mode, mode.name, false );
        run( "compound", compound, mode.mode, mode.name, true );
    }
    return 0;
}
