#define COBJMACROS
#include <windows.h>
#include <roapi.h>
#include <winstring.h>

#include <stdio.h>

static const GUID iid_core_application =
    {0x0aacf7a4, 0x5e1d, 0x49df, {0x80, 0x34, 0xfb, 0x6a, 0x68, 0xbc, 0x5e, 0xd1}};
static const GUID iid_activation_factory =
    {0x00000035, 0x0000, 0x0000, {0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
static const GUID iid_protection_policy_manager_statics2 =
    {0xb68f9a8c, 0x39e0, 0x4649, {0xb2, 0xe4, 0x07, 0x0a, 0xb8, 0xa5, 0x79, 0xb3}};
static const GUID iid_retail_info_statics =
    {0x0712c6b8, 0x8b92, 0x4f2a, {0x84, 0x99, 0x03, 0x1f, 0x17, 0x98, 0xd6, 0xef}};
static const GUID iid_web_authentication_core_manager_statics4 =
    {0x54e633fe, 0x96e0, 0x41e8, {0x98, 0x32, 0x12, 0x98, 0x89, 0x7c, 0x2a, 0xaf}};
static const GUID iid_composition_effect_source_parameter_factory =
    {0xb3d9f276, 0xaba3, 0x4724, {0xac, 0xf3, 0xd0, 0x39, 0x74, 0x64, 0xdb, 0x1c}};

static int check_factory(const WCHAR *class_name, const GUID *iid, const char *label)
{
    IUnknown *factory = NULL;
    HSTRING class_id;
    HRESULT hr;

    hr = WindowsCreateString(class_name, wcslen(class_name), &class_id);
    if (FAILED(hr))
    {
        printf("%s:string:%08lx\n", label, (unsigned long)hr);
        return 1;
    }

    hr = RoGetActivationFactory(class_id, iid, (void **)&factory);
    WindowsDeleteString(class_id);
    printf("%s:%08lx\n", label, (unsigned long)hr);
    if (FAILED(hr)) return 1;

    IUnknown_Release(factory);
    return 0;
}

static int check_sensor_activity_monitor(void)
{
    HRESULT (WINAPI *create_monitor)(IUnknown *, IUnknown **);
    IUnknown *monitor = NULL;
    HMODULE module;
    HRESULT hr;

    module = LoadLibraryW(L"mfsensorgroup.dll");
    create_monitor = module ? (void *)GetProcAddress(module, "MFCreateSensorActivityMonitor") : NULL;
    if (!create_monitor)
    {
        printf("sensor_activity_monitor:missing\n");
        return 1;
    }

    hr = create_monitor(NULL, &monitor);
    printf("sensor_activity_monitor:%08lx\n", (unsigned long)hr);
    if (FAILED(hr)) return 1;

    IUnknown_Release(monitor);
    return 0;
}

int main(void)
{
    int failures = 0;
    HRESULT hr;

    setvbuf(stdout, NULL, _IONBF, 0);
    hr = RoInitialize(RO_INIT_MULTITHREADED);
    if (FAILED(hr))
    {
        printf("ro_initialize:%08lx\n", (unsigned long)hr);
        return 1;
    }

    failures += check_factory(L"Windows.ApplicationModel.Core.CoreApplication",
            &iid_core_application, "core_application");
    failures += check_factory(L"Windows.Networking.Sockets.MessageWebSocket",
            &iid_activation_factory, "message_websocket");
    failures += check_factory(L"Windows.Security.EnterpriseData.ProtectionPolicyManager",
            &iid_protection_policy_manager_statics2, "protection_policy");
    failures += check_factory(L"Windows.System.Profile.RetailInfo",
            &iid_retail_info_statics, "retail_info");
    failures += check_factory(L"Windows.Security.Authentication.Web.Core.WebAuthenticationCoreManager",
            &iid_web_authentication_core_manager_statics4, "web_authentication_manager");
    failures += check_factory(L"Windows.UI.Composition.CompositionEffectSourceParameter",
            &iid_composition_effect_source_parameter_factory, "composition_effect_source_parameter");
    failures += check_sensor_activity_monitor();

    RoUninitialize();
    return failures != 0;
}
