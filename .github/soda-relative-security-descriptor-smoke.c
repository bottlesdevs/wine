/*
 * ntdll: RtlValidRelativeSecurityDescriptor accepts a valid descriptor and refuses a broken one.
 *
 * Microsoft's offreg.dll asks it about every registry file, and Office's installer uses offreg.dll to set up
 * the private registry of Office. When the answer is wrong, the installer makes an empty registry and reports
 * success.
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 */
#include <windows.h>
#include <winternl.h>
#include <sddl.h>
#include <stdio.h>
#include <string.h>

static int checks, failures;

static void check( int good, const char *what )
{
    checks++;
    if (good) return;
    failures++;
    printf( "FAILED: %s\n", what );
}

int main( void )
{
    static const WCHAR *texts[] =
    {
        L"O:SYG:SYD:(A;;GA;;;SY)",
        L"O:BAG:BAD:(A;CI;KA;;;WD)(A;CI;KR;;;BU)",
        L"O:BAG:SYD:P(A;CI;KA;;;SY)(A;CI;KR;;;WD)S:(AU;SA;KA;;;WD)",
    };
    BOOLEAN (WINAPI *valid_relative)( PSECURITY_DESCRIPTOR, ULONG, SECURITY_INFORMATION );
    HMODULE ntdll = GetModuleHandleW( L"ntdll.dll" );
    FARPROC proc = GetProcAddress( ntdll, "RtlValidRelativeSecurityDescriptor" );
    unsigned int i;

    memcpy( &valid_relative, &proc, sizeof(proc) );
    check( proc != NULL, "ntdll has RtlValidRelativeSecurityDescriptor" );
    if (!proc) return 1;

    for (i = 0; i < ARRAYSIZE( texts ); i++)
    {
        PSECURITY_DESCRIPTOR descr = NULL;
        ULONG size = 0;

        check( ConvertStringSecurityDescriptorToSecurityDescriptorW( texts[i], SDDL_REVISION_1, &descr, &size ),
               "make a descriptor" );
        if (!descr) continue;
        check( IsValidSecurityDescriptor( descr ), "IsValidSecurityDescriptor accepts it" );
        check( valid_relative( descr, size, 0 ), "a valid descriptor is accepted" );
        check( valid_relative( descr, size, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION ),
               "a valid descriptor with owner and access list is accepted" );
        ((SECURITY_DESCRIPTOR_RELATIVE *)descr)->Revision = 0;
        check( !valid_relative( descr, size, 0 ), "an unknown revision is refused" );
        LocalFree( descr );
    }

    printf( "%d checks, %d failures\n", checks, failures );
    return failures != 0;
}
