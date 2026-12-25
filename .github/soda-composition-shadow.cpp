#include <windows.h>
#include <roapi.h>
#include <windows.ui.composition.h>
#include <windows.ui.composition.core.h>
#include <windows.ui.composition.desktop.h>
#include <windows.ui.composition.interop.h>
#include <DispatcherQueue.h>
#include <wrl.h>
#include <initializer_list>
#include <math.h>
#include <stdio.h>

using namespace ABI::Windows::UI::Composition;
using namespace Microsoft::WRL;
using ABI::Windows::Foundation::IClosable;
using ABI::Windows::Foundation::Numerics::Vector3;

static const int window_width = 128, window_height = 96;
static bool failed;

static void query(IUnknown *object, const char *name, REFIID iid)
{
    ComPtr<IUnknown> result;
    HRESULT hr = object->QueryInterface(iid, reinterpret_cast<void **>(result.GetAddressOf()));
    printf("case=%s hr=%#lx object=%d\n", name, hr, result != nullptr);
}

static bool same(IUnknown *first, IUnknown *second)
{
    ComPtr<IUnknown> left, right;
    if (!first || !second) return first == second;
    first->QueryInterface(IID_PPV_ARGS(left.GetAddressOf()));
    second->QueryInterface(IID_PPV_ARGS(right.GetAddressOf()));
    return left.Get() == right.Get();
}

static void pump(DWORD milliseconds)
{
    ULONGLONG end = GetTickCount64() + milliseconds;
    MSG message;

    do
    {
        while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE))
        {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
        MsgWaitForMultipleObjects(0, nullptr, FALSE, 10, QS_ALLINPUT);
    } while (GetTickCount64() < end);
}

static bool capture(HWND window, DWORD *pixels)
{
    BITMAPINFO info = {};
    POINT origin = {};
    void *bits = nullptr;
    bool result = false;

    if (!ClientToScreen(window, &origin)) return false;
    info.bmiHeader.biSize = sizeof(info.bmiHeader);
    info.bmiHeader.biWidth = window_width;
    info.bmiHeader.biHeight = -window_height;
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    HDC screen = GetDC(nullptr);
    HDC memory = CreateCompatibleDC(screen);
    HBITMAP bitmap = CreateDIBSection(memory, &info, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (bitmap)
    {
        HGDIOBJ previous = SelectObject(memory, bitmap);
        result = BitBlt(memory, 0, 0, window_width, window_height, screen, origin.x, origin.y, SRCCOPY) != 0;
        GdiFlush();
        memcpy(pixels, bits, window_width * window_height * sizeof(*pixels));
        SelectObject(memory, previous);
        DeleteObject(bitmap);
    }
    DeleteDC(memory);
    ReleaseDC(nullptr, screen);
    return result;
}

static void show_profile(const char *scene, const DWORD *pixels)
{
    printf("info=%s row45=", scene);
    for (int x = 0; x < window_width; ++x) printf("%06lx ", pixels[45 * window_width + x] & 0xffffff);
    printf("\ninfo=%s column60=", scene);
    for (int y = 0; y < window_height; ++y) printf("%06lx ", pixels[y * window_width + 60] & 0xffffff);
    printf("\n");
}

/* The visual covers 30,20 to 70,50 and the moved shadow 42,30 to 82,60. */
static void show_points(const char *scene, const DWORD *pixels)
{
    static const POINT points[] = {{5, 5}, {32, 22}, {60, 40}, {76, 45}, {50, 56}, {28, 35}, {90, 45}, {120, 90}};
    printf("case=render-%s", scene);
    for (const POINT &point : points) printf(" %06lx", pixels[point.y * window_width + point.x] & 0xffffff);
    printf("\n");
}

static void object_state(ICompositor *compositor, IDropShadow *shadow, ISpriteVisual2 *sprite)
{
    ComPtr<ICompositionObject> object;
    ComPtr<ICompositor> owner;
    ComPtr<ICompositionPropertySet> properties;
    ComPtr<ICompositionBrush> mask;
    ComPtr<ICompositionColorBrush> color_brush;
    ComPtr<ICompositionShadow> base, returned;
    ComPtr<IDropShadow2> shadow2;
    ComPtr<ICompositor2> compositor2;
    ComPtr<IDropShadow> closed;
    ComPtr<IClosable> closable;
    ABI::Windows::UI::Color color = {1, 2, 3, 4};
    Vector3 offset = {1, 2, 3};
    CompositionDropShadowSourcePolicy policy = CompositionDropShadowSourcePolicy(9);
    HSTRING name = nullptr;
    FLOAT value = -1;
    ULONG count = 0;
    IID *iids = nullptr;
    HRESULT hr;

    query(shadow, "shadow-base", __uuidof(ICompositionShadow));
    query(shadow, "shadow-object", __uuidof(ICompositionObject));
    query(shadow, "shadow-closable", __uuidof(IClosable));
    query(shadow, "shadow-agile", __uuidof(IAgileObject));
    query(shadow, "shadow-brush", __uuidof(ICompositionBrush));
    hr = shadow->GetRuntimeClassName(&name);
    printf("case=shadow-class hr=%#lx name=%ls\n", hr, WindowsGetStringRawBuffer(name, nullptr));
    WindowsDeleteString(name);
    hr = shadow->GetIids(&count, &iids);
    printf("info=shadow-iids hr=%#lx count=%lu\n", hr, count);
    CoTaskMemFree(iids);
    hr = shadow->get_BlurRadius(&value);
    printf("case=shadow-blur hr=%#lx value=%g\n", hr, value);
    hr = shadow->get_Color(&color);
    printf("case=shadow-color hr=%#lx value=%u,%u,%u,%u\n", hr, color.A, color.R, color.G, color.B);
    hr = shadow->get_Mask(mask.GetAddressOf());
    printf("case=shadow-mask hr=%#lx object=%d\n", hr, mask != nullptr);
    hr = shadow->get_Offset(&offset);
    printf("case=shadow-offset hr=%#lx value=%g,%g,%g\n", hr, offset.X, offset.Y, offset.Z);
    hr = shadow->get_Opacity(&value);
    printf("case=shadow-opacity hr=%#lx value=%g\n", hr, value);
    hr = ComPtr<IDropShadow>(shadow).As(&shadow2);
    printf("case=shadow-second hr=%#lx object=%d\n", hr, shadow2 != nullptr);
    if (shadow2)
    {
        hr = shadow2->get_SourcePolicy(&policy);
        printf("case=shadow-policy hr=%#lx value=%d\n", hr, policy);
        hr = shadow2->put_SourcePolicy(CompositionDropShadowSourcePolicy(7));
        printf("case=shadow-policy-range hr=%#lx\n", hr);
        shadow2->put_SourcePolicy(CompositionDropShadowSourcePolicy_Default);
    }
    for (FLOAT blur : {-1.0f, 0.0f, 100.0f, 1000.0f, NAN})
    {
        hr = shadow->put_BlurRadius(blur);
        shadow->get_BlurRadius(&value);
        printf("case=shadow-blur-set value=%g hr=%#lx result=%g\n", isnan(blur) ? -9999 : blur, hr, value);
    }
    for (FLOAT opacity : {-0.5f, 0.5f, 2.0f, NAN})
    {
        hr = shadow->put_Opacity(opacity);
        shadow->get_Opacity(&value);
        printf("case=shadow-opacity-set value=%g hr=%#lx result=%g\n", isnan(opacity) ? -9999 : opacity, hr, value);
    }
    hr = compositor->CreateColorBrushWithColor({128, 0, 0, 0}, color_brush.GetAddressOf());
    if (SUCCEEDED(hr)) hr = color_brush.As(&mask);
    if (SUCCEEDED(hr)) hr = shadow->put_Mask(mask.Get());
    printf("case=shadow-mask-set hr=%#lx\n", hr);
    ComPtr<ICompositionBrush> returned_mask;
    hr = shadow->get_Mask(returned_mask.GetAddressOf());
    printf("case=shadow-mask-value hr=%#lx same=%d\n", hr, same(returned_mask.Get(), mask.Get()));
    hr = shadow->put_Mask(nullptr);
    printf("case=shadow-mask-clear hr=%#lx\n", hr);
    ComPtr<IDropShadow>(shadow).As(&object);
    hr = object->get_Compositor(owner.GetAddressOf());
    printf("case=shadow-compositor hr=%#lx same=%d\n", hr, same(owner.Get(), compositor));
    hr = object->get_Properties(properties.GetAddressOf());
    printf("case=shadow-properties hr=%#lx object=%d\n", hr, properties != nullptr);

    ComPtr<IDropShadow>(shadow).As(&base);
    hr = sprite->get_Shadow(returned.GetAddressOf());
    printf("case=sprite-shadow hr=%#lx object=%d\n", hr, returned != nullptr);
    returned.Reset();
    hr = sprite->put_Shadow(base.Get());
    printf("case=sprite-shadow-set hr=%#lx\n", hr);
    hr = sprite->get_Shadow(returned.GetAddressOf());
    printf("case=sprite-shadow-value hr=%#lx same=%d\n", hr, same(returned.Get(), base.Get()));
    hr = sprite->put_Shadow(nullptr);
    printf("case=sprite-shadow-clear hr=%#lx\n", hr);

    ComPtr<ICompositor>(compositor).As(&compositor2);
    if (FAILED(compositor2->CreateDropShadow(closed.GetAddressOf())) || FAILED(closed.As(&closable))) return;
    hr = closable->Close();
    printf("case=closed-close hr=%#lx\n", hr);
    hr = closable->Close();
    printf("case=closed-again hr=%#lx\n", hr);
    hr = closed->get_BlurRadius(&value);
    printf("case=closed-blur hr=%#lx\n", hr);
    hr = closed->put_BlurRadius(3.0f);
    printf("case=closed-blur-set hr=%#lx\n", hr);
}

static bool render(ICompositor *compositor, Core::ICompositorController *controller, HWND window)
{
    enum scene_flags
    {
        NO_BRUSH = 1, HALF_BRUSH = 2, HALF_MASK = 4, INHERIT = 8, CLIPPED = 16, CHILD = 32, SCALED = 64, NO_SHADOW = 128,
        CLOSED = 256,
    };
    static const struct
    {
        const char *name;
        FLOAT blur, x, y, opacity, visual_opacity;
        ABI::Windows::UI::Color color;
        unsigned flags;
    }
    scenes[] =
    {
        {"sharp", 0, 12, 10, 1, 1, {255, 0, 0, 0}, 0},
        {"default-blur", 9, 12, 10, 1, 1, {255, 0, 0, 0}, 0},
        {"wide-blur", 18, 0, 0, 1, 1, {255, 0, 0, 0}, 0},
        {"no-brush", 0, 12, 10, 1, 1, {255, 0, 0, 0}, NO_BRUSH},
        {"half-brush", 0, 12, 10, 1, 1, {255, 0, 0, 0}, HALF_BRUSH},
        {"visual-opacity", 0, 12, 10, 1, 0.5f, {255, 0, 0, 0}, 0},
        {"shadow-opacity", 0, 12, 10, 0.5f, 1, {255, 255, 0, 0}, 0},
        {"shadow-alpha", 0, 12, 10, 1, 1, {128, 255, 0, 0}, 0},
        {"mask", 0, 12, 10, 1, 1, {255, 0, 0, 0}, HALF_MASK},
        {"mask-no-brush", 0, 12, 10, 1, 1, {255, 0, 0, 0}, HALF_MASK | NO_BRUSH},
        {"inherit", 0, 12, 10, 1, 1, {255, 0, 0, 0}, INHERIT},
        {"inherit-half-brush", 0, 12, 10, 1, 1, {255, 0, 0, 0}, INHERIT | HALF_BRUSH},
        {"inherit-no-brush", 0, 12, 10, 1, 1, {255, 0, 0, 0}, INHERIT | NO_BRUSH},
        {"inherit-mask", 0, 12, 10, 1, 1, {255, 0, 0, 0}, INHERIT | HALF_MASK},
        {"clip", 0, 12, 10, 1, 1, {255, 0, 0, 0}, CLIPPED},
        {"child", 0, 12, 10, 1, 1, {255, 0, 0, 0}, NO_BRUSH | CHILD},
        {"scaled-blur", 9, 6, 5, 1, 1, {255, 0, 0, 0}, SCALED},
        {"removed", 0, 12, 10, 1, 1, {255, 0, 0, 0}, NO_SHADOW},
        {"closed", 0, 12, 10, 1, 1, {255, 0, 0, 0}, CLOSED},
        {"closed-mask", 0, 12, 10, 1, 1, {255, 0, 0, 0}, CLOSED | HALF_MASK},
    };
    ComPtr<ICompositor2> compositor2;
    ComPtr<Desktop::ICompositorDesktopInterop> desktop;
    ComPtr<Desktop::IDesktopWindowTarget> desktop_target;
    ComPtr<ICompositionTarget> target;
    static DWORD pixels[window_width * window_height];
    bool success = false;

    ComPtr<ICompositor>(compositor).As(&compositor2);
    if (FAILED(ComPtr<ICompositor>(compositor).As(&desktop)) ||
            FAILED(desktop->CreateDesktopWindowTarget(window, TRUE, desktop_target.GetAddressOf())) ||
            FAILED(desktop_target.As(&target))) return false;
    for (const auto &scene : scenes)
    {
        const FLOAT scale = scene.flags & SCALED ? 2.0f : 1.0f;
        ComPtr<IContainerVisual> root;
        ComPtr<IVisual> root_visual, visual, child_visual;
        ComPtr<IVisualCollection> children, sprite_children;
        ComPtr<ISpriteVisual> sprite, child;
        ComPtr<ISpriteVisual2> sprite2;
        ComPtr<IContainerVisual> container;
        ComPtr<ICompositionColorBrush> fill, mask;
        ComPtr<ICompositionBrush> fill_brush, mask_brush;
        ComPtr<IDropShadow> shadow;
        ComPtr<IDropShadow2> shadow2;
        ComPtr<ICompositionShadow> base;
        ComPtr<IInsetClip> inset;
        ComPtr<ICompositionClip> clip;
        ABI::Windows::UI::Color fill_color = {255, 0, 255, 0};

        if (scene.flags & HALF_BRUSH) fill_color.A = 128;
        if (FAILED(compositor->CreateContainerVisual(root.GetAddressOf())) || FAILED(root.As(&root_visual)) ||
                FAILED(root->get_Children(children.GetAddressOf())) ||
                FAILED(compositor->CreateSpriteVisual(sprite.GetAddressOf())) || FAILED(sprite.As(&visual)) ||
                FAILED(sprite.As(&sprite2)) || FAILED(sprite.As(&container)) ||
                FAILED(compositor->CreateColorBrushWithColor(fill_color, fill.GetAddressOf())) ||
                FAILED(fill.As(&fill_brush)) ||
                FAILED(compositor->CreateColorBrushWithColor({128, 0, 0, 0}, mask.GetAddressOf())) ||
                FAILED(mask.As(&mask_brush)) ||
                FAILED(compositor2->CreateDropShadow(shadow.GetAddressOf())) || FAILED(shadow.As(&base)) ||
                FAILED(root_visual->put_Size({128.0f, 96.0f})) ||
                FAILED(visual->put_Size({40.0f / scale, 30.0f / scale})) ||
                FAILED(visual->put_Scale({scale, scale, 1.0f})) ||
                FAILED(visual->put_Offset({30.0f, 20.0f, 0.0f})) ||
                FAILED(visual->put_Opacity(scene.visual_opacity)) ||
                FAILED(shadow->put_BlurRadius(scene.blur)) ||
                FAILED(shadow->put_Offset({scene.x, scene.y, 0.0f})) ||
                FAILED(shadow->put_Opacity(scene.opacity)) || FAILED(shadow->put_Color(scene.color)) ||
                FAILED(children->InsertAtTop(visual.Get())) || FAILED(target->put_Root(root_visual.Get()))) goto done;
        if (!(scene.flags & NO_BRUSH) && FAILED(sprite->put_Brush(fill_brush.Get()))) goto done;
        if ((scene.flags & HALF_MASK) && FAILED(shadow->put_Mask(mask_brush.Get()))) goto done;
        if ((scene.flags & INHERIT) && (FAILED(shadow.As(&shadow2)) || FAILED(shadow2->put_SourcePolicy(
                CompositionDropShadowSourcePolicy_InheritFromVisualContent)))) goto done;
        if ((scene.flags & CLIPPED) && (FAILED(compositor->CreateInsetClip(inset.GetAddressOf())) ||
                FAILED(inset.As(&clip)) || FAILED(visual->put_Clip(clip.Get())))) goto done;
        if ((scene.flags & CHILD) && (FAILED(compositor->CreateSpriteVisual(child.GetAddressOf())) ||
                FAILED(child.As(&child_visual)) || FAILED(child_visual->put_Size({20.0f, 15.0f})) ||
                FAILED(child->put_Brush(fill_brush.Get())) ||
                FAILED(container->get_Children(sprite_children.GetAddressOf())) ||
                FAILED(sprite_children->InsertAtTop(child_visual.Get())))) goto done;
        if (FAILED(sprite2->put_Shadow(base.Get()))) goto done;
        if ((scene.flags & NO_SHADOW) && FAILED(sprite2->put_Shadow(nullptr))) goto done;
        if (FAILED(controller->Commit())) goto done;
        if (scene.flags & CLOSED)
        {
            ComPtr<IClosable> closable;

            pump(100);
            if (FAILED(shadow.As(&closable)) || FAILED(closable->Close()) || FAILED(controller->Commit())) goto done;
        }
        pump(250);
        if (!capture(window, pixels)) goto done;
        show_points(scene.name, pixels);
        show_profile(scene.name, pixels);
    }
    success = true;

done:
    target->put_Root(nullptr);
    controller->Commit();
    return success;
}

int main()
{
    const WCHAR class_name[] = L"Windows.UI.Composition.Core.CompositorController";
    HSTRING name = nullptr;
    HRESULT hr;

    setvbuf(stdout, nullptr, _IONBF, 0);
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    if (FAILED(RoInitialize(RO_INIT_MULTITHREADED))) return 1;
    {
        DispatcherQueueOptions options = {sizeof(options), DQTYPE_THREAD_CURRENT, DQTAT_COM_NONE};
        ComPtr<ABI::Windows::System::IDispatcherQueueController> queue;
        ComPtr<IInspectable> instance;
        ComPtr<Core::ICompositorController> controller;
        ComPtr<ICompositor> compositor;
        ComPtr<ICompositor2> compositor2;
        ComPtr<ISpriteVisual> sprite;
        ComPtr<ISpriteVisual2> sprite2;
        ComPtr<IDropShadow> shadow;

        hr = CreateDispatcherQueueController(options, queue.GetAddressOf());
        if (SUCCEEDED(hr)) hr = WindowsCreateString(class_name, ARRAYSIZE(class_name) - 1, &name);
        if (SUCCEEDED(hr)) hr = RoActivateInstance(name, instance.GetAddressOf());
        WindowsDeleteString(name);
        if (SUCCEEDED(hr)) hr = instance.As(&controller);
        if (SUCCEEDED(hr)) hr = controller->get_Compositor(compositor.GetAddressOf());
        if (SUCCEEDED(hr)) hr = compositor.As(&compositor2);
        if (SUCCEEDED(hr)) hr = compositor->CreateSpriteVisual(sprite.GetAddressOf());
        printf("case=compositor hr=%#lx\n", hr);
        if (FAILED(hr)) return 1;
        hr = sprite.As(&sprite2);
        printf("case=sprite-second hr=%#lx object=%d\n", hr, sprite2 != nullptr);
        if (FAILED(hr)) return 1;
        hr = compositor2->CreateDropShadow(shadow.GetAddressOf());
        printf("case=create-shadow hr=%#lx object=%d\n", hr, shadow != nullptr);
        if (FAILED(hr) || !shadow) return 1;
        object_state(compositor.Get(), shadow.Get(), sprite2.Get());

        HWND window = CreateWindowExW(WS_EX_TOPMOST, L"STATIC", L"Composition shadow control",
                WS_POPUP | SS_WHITERECT, 20, 20, window_width, window_height, nullptr, nullptr,
                GetModuleHandleW(nullptr), nullptr);
        if (!window) return 1;
        ShowWindow(window, SW_SHOWNOACTIVATE);
        UpdateWindow(window);
        pump(100);
        if (!render(compositor.Get(), controller.Get(), window)) failed = true;
        printf("case=finished failed=%d\n", failed);
        DestroyWindow(window);
    }
    RoUninitialize();
    return failed;
}
