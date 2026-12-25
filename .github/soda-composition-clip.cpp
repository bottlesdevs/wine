#include <windows.h>
#include <roapi.h>
#include <windows.ui.composition.h>
#include <windows.ui.composition.core.h>
#include <windows.ui.composition.desktop.h>
#include <windows.ui.composition.interop.h>
#include <windows.graphics.interop.h>
#include <DispatcherQueue.h>
#include <d2d1.h>
#include <wrl.h>
#include <initializer_list>
#include <stdio.h>

using namespace ABI::Windows::Graphics;
using namespace ABI::Windows::UI::Composition;
using namespace Microsoft::WRL;
using ABI::Windows::Foundation::IClosable;
using ABI::Windows::Foundation::TimeSpan;
using ABI::Windows::Foundation::Numerics::Matrix3x2;
using ABI::Windows::Foundation::Numerics::Vector2;

static const int window_width = 128, window_height = 96;
static bool failed;

class GeometrySource : public RuntimeClass<RuntimeClassFlags<WinRtClassicComMix>,
                                         IGeometrySource2D, IGeometrySource2DInterop>
{
    InspectableClass(L"Soda.GeometrySource", BaseTrust);
    ComPtr<ID2D1Geometry> geometry;

public:
    explicit GeometrySource(ID2D1Geometry *value) : geometry(value) {}

    HRESULT STDMETHODCALLTYPE GetGeometry(ID2D1Geometry **value) override
    {
        return geometry.CopyTo(value);
    }

    HRESULT STDMETHODCALLTYPE TryGetGeometryUsingFactory(ID2D1Factory *factory, ID2D1Geometry **value) override
    {
        ComPtr<ID2D1Factory> owner;
        if (!value) return E_POINTER;
        *value = nullptr;
        geometry->GetFactory(owner.GetAddressOf());
        return owner.Get() == factory ? geometry.CopyTo(value) : S_OK;
    }
};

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

/* An L shape: 4,2 to 28,22 without its 16,2 to 28,12 corner. */
static HRESULT create_path(ICompositionPath **path)
{
    static const D2D1_POINT_2F points[] = {{16, 2}, {16, 12}, {28, 12}, {28, 22}, {4, 22}};
    const WCHAR class_name[] = L"Windows.UI.Composition.CompositionPath";
    ComPtr<ID2D1Factory> factory;
    ComPtr<ID2D1PathGeometry> geometry;
    ComPtr<ID2D1GeometrySink> sink;
    ComPtr<ICompositionPathFactory> path_factory;
    HSTRING name = nullptr;
    HRESULT hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, factory.GetAddressOf());

    if (SUCCEEDED(hr)) hr = factory->CreatePathGeometry(geometry.GetAddressOf());
    if (SUCCEEDED(hr)) hr = geometry->Open(sink.GetAddressOf());
    if (FAILED(hr)) return hr;
    sink->BeginFigure({4, 2}, D2D1_FIGURE_BEGIN_FILLED);
    sink->AddLines(points, ARRAYSIZE(points));
    sink->EndFigure(D2D1_FIGURE_END_CLOSED);
    if (FAILED(hr = sink->Close())) return hr;
    ComPtr<GeometrySource> source = Make<GeometrySource>(geometry.Get());
    if (FAILED(hr = WindowsCreateString(class_name, ARRAYSIZE(class_name) - 1, &name))) return hr;
    hr = RoGetActivationFactory(name, IID_PPV_ARGS(path_factory.GetAddressOf()));
    WindowsDeleteString(name);
    if (SUCCEEDED(hr)) hr = path_factory->Create(source.Get(), path);
    return hr;
}

static HRESULT create_geometry(ICompositor5 *compositor, ICompositionPath *path, ICompositionGeometry **geometry)
{
    ComPtr<ICompositionPathGeometry> path_geometry;
    HRESULT hr = path ? compositor->CreatePathGeometryWithPath(path, path_geometry.GetAddressOf())
            : compositor->CreatePathGeometry(path_geometry.GetAddressOf());
    return SUCCEEDED(hr) ? path_geometry.CopyTo(geometry) : hr;
}

static void clip_state(ICompositor *compositor, ICompositionClip *clip, const char *name)
{
    ComPtr<ICompositionClip2> clip2;
    ComPtr<ICompositionObject> object;
    ComPtr<ICompositor> owner;
    ComPtr<ICompositionPropertySet> properties;
    HSTRING class_name = nullptr;
    Vector2 vector = {-1, -1};
    Matrix3x2 matrix = {};
    FLOAT value = -1;
    HRESULT hr;

    printf("case=clip object=%s\n", name);
    query(clip, "clip-object", __uuidof(ICompositionObject));
    query(clip, "clip-object-second", __uuidof(ICompositionObject2));
    query(clip, "clip-closable", __uuidof(IClosable));
    query(clip, "clip-agile", __uuidof(IAgileObject));
    query(clip, "clip-inset", __uuidof(IInsetClip));
    query(clip, "clip-geometric", __uuidof(ICompositionGeometricClip));
    hr = clip->GetRuntimeClassName(&class_name);
    printf("case=clip-class hr=%#lx name=%ls\n", hr, WindowsGetStringRawBuffer(class_name, nullptr));
    WindowsDeleteString(class_name);
    ComPtr<ICompositionClip>(clip).As(&object);
    hr = object->get_Compositor(owner.GetAddressOf());
    printf("case=clip-compositor hr=%#lx same=%d\n", hr, same(owner.Get(), compositor));
    hr = object->get_Properties(properties.GetAddressOf());
    printf("case=clip-properties hr=%#lx object=%d\n", hr, properties != nullptr);
    hr = ComPtr<ICompositionClip>(clip).As(&clip2);
    printf("case=clip-second hr=%#lx object=%d\n", hr, clip2 != nullptr);
    if (!clip2) return;
    hr = clip2->get_AnchorPoint(&vector);
    printf("case=clip-anchor hr=%#lx value=%g,%g\n", hr, vector.X, vector.Y);
    hr = clip2->get_CenterPoint(&vector);
    printf("case=clip-center hr=%#lx value=%g,%g\n", hr, vector.X, vector.Y);
    hr = clip2->get_Offset(&vector);
    printf("case=clip-offset hr=%#lx value=%g,%g\n", hr, vector.X, vector.Y);
    hr = clip2->get_Scale(&vector);
    printf("case=clip-scale hr=%#lx value=%g,%g\n", hr, vector.X, vector.Y);
    hr = clip2->get_RotationAngle(&value);
    printf("case=clip-angle hr=%#lx value=%g\n", hr, value);
    hr = clip2->get_TransformMatrix(&matrix);
    printf("case=clip-matrix hr=%#lx value=%g,%g,%g,%g,%g,%g\n", hr, matrix.M11, matrix.M12,
            matrix.M21, matrix.M22, matrix.M31, matrix.M32);
    hr = clip2->put_RotationAngleInDegrees(90.0f);
    clip2->get_RotationAngle(&value);
    printf("case=clip-degrees-set hr=%#lx value=%.4f\n", hr, value);
    hr = clip2->put_RotationAngle(1.0f);
    clip2->get_RotationAngleInDegrees(&value);
    printf("case=clip-radians-set hr=%#lx value=%.3f\n", hr, value);
    hr = clip2->put_AnchorPoint({2, -3});
    clip2->get_AnchorPoint(&vector);
    printf("case=clip-anchor-set hr=%#lx value=%g,%g\n", hr, vector.X, vector.Y);
    hr = clip2->put_Scale({0, -2});
    clip2->get_Scale(&vector);
    printf("case=clip-scale-set hr=%#lx value=%g,%g\n", hr, vector.X, vector.Y);
}

static void closed_state(ICompositionClip *clip)
{
    ComPtr<IClosable> closable;
    ComPtr<ICompositionClip2> clip2;
    ComPtr<IInsetClip> inset;
    ComPtr<ICompositionGeometricClip> geometric;
    ComPtr<ICompositionGeometry> geometry;
    Vector2 vector;
    FLOAT value;
    HRESULT hr;

    if (FAILED(ComPtr<ICompositionClip>(clip).As(&closable))) return;
    hr = closable->Close();
    printf("case=closed-close hr=%#lx\n", hr);
    hr = closable->Close();
    printf("case=closed-again hr=%#lx\n", hr);
    if (SUCCEEDED(ComPtr<ICompositionClip>(clip).As(&clip2)))
    {
        hr = clip2->get_Offset(&vector);
        printf("case=closed-offset hr=%#lx\n", hr);
        hr = clip2->put_Offset({1, 1});
        printf("case=closed-offset-set hr=%#lx\n", hr);
    }
    if (SUCCEEDED(ComPtr<ICompositionClip>(clip).As(&inset)))
    {
        hr = inset->get_LeftInset(&value);
        printf("case=closed-inset hr=%#lx\n", hr);
        hr = inset->put_LeftInset(1.0f);
        printf("case=closed-inset-set hr=%#lx\n", hr);
    }
    if (SUCCEEDED(ComPtr<ICompositionClip>(clip).As(&geometric)))
    {
        hr = geometric->get_Geometry(geometry.GetAddressOf());
        printf("case=closed-geometry hr=%#lx\n", hr);
        hr = geometric->put_Geometry(nullptr);
        printf("case=closed-geometry-set hr=%#lx\n", hr);
    }
}

static HRESULT animate(ICompositor *compositor, ICompositionClip *clip, const WCHAR *property, FLOAT value)
{
    ComPtr<IScalarKeyFrameAnimation> scalar;
    ComPtr<IKeyFrameAnimation> key_frame;
    ComPtr<ICompositionAnimation> animation;
    ComPtr<ICompositionObject> object;
    HSTRING name = nullptr;
    HRESULT hr = compositor->CreateScalarKeyFrameAnimation(scalar.GetAddressOf());

    if (SUCCEEDED(hr)) hr = scalar->InsertKeyFrame(1.0f, value);
    if (SUCCEEDED(hr)) hr = scalar.As(&key_frame);
    if (SUCCEEDED(hr)) hr = key_frame->put_Duration(TimeSpan{10000});
    if (SUCCEEDED(hr)) hr = scalar.As(&animation);
    if (SUCCEEDED(hr)) hr = ComPtr<ICompositionClip>(clip).As(&object);
    if (SUCCEEDED(hr)) hr = WindowsCreateString(property, static_cast<UINT32>(wcslen(property)), &name);
    if (SUCCEEDED(hr)) hr = object->StartAnimation(name, animation.Get());
    WindowsDeleteString(name);
    return hr;
}

static void object_state(ICompositor *compositor, ICompositor5 *compositor5, ICompositor6 *compositor6,
        ICompositionPath *path)
{
    ComPtr<ICompositionGeometricClip> geometric, with_geometry, without_geometry;
    ComPtr<ICompositionGeometry> geometry, returned;
    ComPtr<ICompositionViewBox> view_box;
    ComPtr<ICompositionClip> clip, geometric_clip, inset_clip;
    ComPtr<ICompositionGeometricClip> animated;
    ComPtr<IInsetClip> inset, animated_inset;
    HRESULT hr;

    if (FAILED(compositor6->CreateGeometricClip(animated.GetAddressOf())) ||
            FAILED(animated.As(&geometric_clip)) ||
            FAILED(compositor->CreateInsetClip(animated_inset.GetAddressOf())) ||
            FAILED(animated_inset.As(&inset_clip))) return;
    hr = compositor6->CreateGeometricClip(geometric.GetAddressOf());
    printf("case=create-clip hr=%#lx object=%d\n", hr, geometric != nullptr);
    if (geometric)
    {
        hr = geometric->get_Geometry(returned.GetAddressOf());
        printf("case=clip-geometry hr=%#lx object=%d\n", hr, returned != nullptr);
        hr = geometric->get_ViewBox(view_box.GetAddressOf());
        printf("case=clip-view-box hr=%#lx object=%d\n", hr, view_box != nullptr);
        hr = geometric->put_ViewBox(nullptr);
        printf("case=clip-view-box-clear hr=%#lx\n", hr);
        hr = create_geometry(compositor5, path, geometry.GetAddressOf());
        if (SUCCEEDED(hr)) hr = geometric->put_Geometry(geometry.Get());
        printf("case=clip-geometry-set hr=%#lx\n", hr);
        returned.Reset();
        hr = geometric->get_Geometry(returned.GetAddressOf());
        printf("case=clip-geometry-value hr=%#lx same=%d\n", hr, same(returned.Get(), geometry.Get()));
        hr = geometric->put_Geometry(nullptr);
        printf("case=clip-geometry-clear hr=%#lx\n", hr);
        if (SUCCEEDED(geometric.As(&clip)))
        {
            clip_state(compositor, clip.Get(), "geometric");
            closed_state(clip.Get());
        }
    }
    for (const WCHAR *property : {L"LeftInset", L"Offset.X", L"Missing", L"TransformMatrix"})
        for (ICompositionClip *target : {geometric_clip.Get(), inset_clip.Get()})
            printf("case=animate-property name=%ls inset=%d hr=%#lx\n", property, target == inset_clip.Get(),
                    animate(compositor, target, property, 1.0f));
    hr = compositor6->CreateGeometricClipWithGeometry(geometry.Get(), with_geometry.GetAddressOf());
    printf("case=create-with-geometry hr=%#lx object=%d\n", hr, with_geometry != nullptr);
    returned.Reset();
    if (with_geometry) with_geometry->get_Geometry(returned.GetAddressOf());
    printf("case=create-with-geometry-value same=%d\n", same(returned.Get(), geometry.Get()));
    hr = compositor6->CreateGeometricClipWithGeometry(nullptr, without_geometry.GetAddressOf());
    printf("case=create-without-geometry hr=%#lx object=%d\n", hr, without_geometry != nullptr);
    clip.Reset();
    if (SUCCEEDED(compositor->CreateInsetClip(inset.GetAddressOf())) && SUCCEEDED(inset.As(&clip)))
    {
        clip_state(compositor, clip.Get(), "inset");
        closed_state(clip.Get());
    }
}

/* The visual covers 30,20 to 70,50. */
static void show_area(const char *scene, const DWORD *pixels, bool compared)
{
    static const POINT points[] = {{31, 21}, {36, 24}, {50, 24}, {36, 38}, {50, 38}, {62, 38}, {68, 48}, {80, 45}};
    int left = window_width, top = window_height, right = 0, bottom = 0, count = 0;

    for (int y = 0; y < window_height; ++y)
        for (int x = 0; x < window_width; ++x)
        {
            if ((pixels[y * window_width + x] & 0xffffff) == 0xffffff) continue;
            left = min(left, x);
            top = min(top, y);
            right = max(right, x + 1);
            bottom = max(bottom, y + 1);
            ++count;
        }
    if (!count) left = top = 0;
    printf("%s=render-%s area=%d,%d,%d,%d count=%d", compared ? "case" : "info", scene, left, top, right, bottom, count);
    for (const POINT &point : points) printf(" %06lx", pixels[point.y * window_width + point.x] & 0xffffff);
    printf("\n");
}

static bool render(ICompositor *compositor, ICompositor5 *compositor5, ICompositor6 *compositor6,
        Core::ICompositorController *controller, ICompositionPath *path, HWND window)
{
    enum scene_flags
    {
        GEOMETRIC = 1, NO_GEOMETRY = 2, NO_PATH = 4, TRIMMED = 8, CHILD = 16, SHADOW = 32, CLOSED = 64, REPLACED = 128,
    };
    static const Matrix3x2 identity = {1, 0, 0, 1, 0, 0}, double_x = {2, 0, 0, 1, 0, 0}, turn = {0, 1, -1, 0, 24, 0};
    static const struct
    {
        const char *name;
        unsigned flags;
        Vector2 anchor, center, offset, scale;
        FLOAT degrees;
        Matrix3x2 matrix;
        const WCHAR *property;
        FLOAT value;
    }
    scenes[] =
    {
        {"geometry", GEOMETRIC, {}, {}, {}, {1, 1}, 0, identity, nullptr, 0},
        {"geometry-none", GEOMETRIC | NO_GEOMETRY, {}, {}, {}, {1, 1}, 0, identity, nullptr, 0},
        {"geometry-no-path", GEOMETRIC | NO_PATH, {}, {}, {}, {1, 1}, 0, identity, nullptr, 0},
        {"geometry-trimmed", GEOMETRIC | TRIMMED, {}, {}, {}, {1, 1}, 0, identity, nullptr, 0},
        {"geometry-child", GEOMETRIC | CHILD, {}, {}, {}, {1, 1}, 0, identity, nullptr, 0},
        {"geometry-shadow", GEOMETRIC | SHADOW, {}, {}, {}, {1, 1}, 0, identity, nullptr, 0},
        {"geometry-closed", GEOMETRIC | CLOSED, {}, {}, {}, {1, 1}, 0, identity, nullptr, 0},
        {"geometry-replaced", GEOMETRIC | REPLACED, {}, {}, {}, {1, 1}, 0, identity, nullptr, 0},
        {"geometry-anchor", GEOMETRIC, {0.25f, 0.1f}, {}, {}, {1, 1}, 0, identity, nullptr, 0},
        {"geometry-offset", GEOMETRIC, {}, {}, {6, 4}, {1, 1}, 0, identity, nullptr, 0},
        {"geometry-offset-out", GEOMETRIC, {}, {}, {20, 0}, {1, 1}, 0, identity, nullptr, 0},
        {"geometry-scale", GEOMETRIC, {}, {}, {}, {0.5f, 1}, 0, identity, nullptr, 0},
        {"geometry-scale-center", GEOMETRIC, {}, {20, 10}, {}, {0.5f, 1}, 0, identity, nullptr, 0},
        {"geometry-rotate", GEOMETRIC, {}, {16, 12}, {}, {1, 1}, 90, identity, nullptr, 0},
        {"geometry-matrix", GEOMETRIC, {}, {}, {}, {1, 1}, 0, double_x, nullptr, 0},
        {"geometry-scale-rotate", GEOMETRIC, {}, {16, 12}, {}, {0.5f, 1}, 90, identity, nullptr, 0},
        {"geometry-offset-scale", GEOMETRIC, {}, {}, {8, 4}, {0.5f, 1}, 0, identity, nullptr, 0},
        {"geometry-offset-matrix", GEOMETRIC, {}, {}, {4, 2}, {0.5f, 1}, 0, double_x, nullptr, 0},
        {"geometry-matrix-scale", GEOMETRIC, {}, {}, {}, {0.5f, 1}, 0, turn, nullptr, 0},
        {"geometry-matrix-center", GEOMETRIC, {}, {8, 4}, {}, {0.5f, 1}, 0, turn, nullptr, 0},
        {"geometry-anchor-scale", GEOMETRIC, {0.25f, 0.1f}, {}, {}, {0.5f, 1}, 0, identity, nullptr, 0},
        {"inset", 0, {}, {}, {}, {1, 1}, 0, identity, nullptr, 0},
        {"inset-closed", CLOSED, {}, {}, {}, {1, 1}, 0, identity, nullptr, 0},
        {"inset-anchor", 0, {0.25f, 0.1f}, {}, {}, {1, 1}, 0, identity, nullptr, 0},
        {"inset-offset", 0, {}, {}, {3, 2}, {1, 1}, 0, identity, nullptr, 0},
        {"inset-scale-center", 0, {}, {20, 10}, {}, {0.5f, 1}, 0, identity, nullptr, 0},
        {"inset-rotate", 0, {}, {20, 15}, {}, {1, 1}, 90, identity, nullptr, 0},
        {"inset-matrix", 0, {}, {}, {}, {0.5f, 1}, 0, turn, nullptr, 0},
        {"inset-animated", 0, {}, {}, {}, {1, 1}, 0, identity, L"LeftInset", 14},
        {"inset-animated-offset", 0, {}, {}, {}, {1, 1}, 0, identity, L"Offset.X", 6},
        {"inset-animated-scale", 0, {}, {}, {}, {1, 1}, 0, identity, L"Scale.X", 0.5f},
        {"inset-animated-angle", 0, {}, {20, 15}, {}, {1, 1}, 0, identity, L"RotationAngleInDegrees", 90},
        {"inset-anchor-scale", 0, {0.1f, 0.1f}, {20, 10}, {}, {0.5f, 1}, 0, identity, nullptr, 0},
        {"inset-anchor-rotate", 0, {0.1f, 0.2f}, {20, 15}, {}, {1, 1}, 90, identity, nullptr, 0},
        {"inset-anchor-matrix", 0, {0.1f, 0.2f}, {}, {}, {0.5f, 1}, 0, turn, nullptr, 0},
        {"inset-tilted", 0, {}, {20, 15}, {}, {1, 1}, 45, identity, nullptr, 0},
        {"geometry-tilted", GEOMETRIC, {}, {16, 12}, {}, {1, 1}, 45, identity, nullptr, 0},
        {"geometry-animated-offset", GEOMETRIC, {}, {}, {}, {1, 1}, 0, identity, L"Offset.Y", 4},
    };
    ComPtr<Desktop::ICompositorDesktopInterop> desktop;
    ComPtr<Desktop::IDesktopWindowTarget> desktop_target;
    ComPtr<ICompositionTarget> target;
    static DWORD pixels[window_width * window_height];
    bool success = false;

    if (FAILED(ComPtr<ICompositor>(compositor).As(&desktop)) ||
            FAILED(desktop->CreateDesktopWindowTarget(window, TRUE, desktop_target.GetAddressOf())) ||
            FAILED(desktop_target.As(&target))) return false;
    for (const auto &scene : scenes)
    {
        ComPtr<IContainerVisual> root, container;
        ComPtr<IVisual> root_visual, visual, child_visual;
        ComPtr<IVisualCollection> children, sprite_children;
        ComPtr<ISpriteVisual> sprite, child;
        ComPtr<ICompositionColorBrush> fill, child_fill;
        ComPtr<ICompositionBrush> fill_brush, child_brush;
        ComPtr<ICompositionGeometry> geometry;
        ComPtr<ICompositionGeometricClip> geometric;
        ComPtr<IInsetClip> inset;
        ComPtr<ICompositionClip> clip;
        ComPtr<ICompositionClip2> clip2;
        ComPtr<IClosable> closable;

        if (FAILED(compositor->CreateContainerVisual(root.GetAddressOf())) || FAILED(root.As(&root_visual)) ||
                FAILED(root->get_Children(children.GetAddressOf())) ||
                FAILED(compositor->CreateSpriteVisual(sprite.GetAddressOf())) || FAILED(sprite.As(&visual)) ||
                FAILED(sprite.As(&container)) ||
                FAILED(compositor->CreateColorBrushWithColor({255, 0, 255, 0}, fill.GetAddressOf())) ||
                FAILED(fill.As(&fill_brush)) || FAILED(sprite->put_Brush(fill_brush.Get())) ||
                FAILED(root_visual->put_Size({128.0f, 96.0f})) || FAILED(visual->put_Size({40.0f, 30.0f})) ||
                FAILED(visual->put_Offset({30.0f, 20.0f, 0.0f})) ||
                FAILED(children->InsertAtTop(visual.Get())) || FAILED(target->put_Root(root_visual.Get()))) goto done;
        if (scene.flags & GEOMETRIC)
        {
            if (FAILED(create_geometry(compositor5, scene.flags & NO_PATH ? nullptr : path, geometry.GetAddressOf())) ||
                    FAILED(compositor6->CreateGeometricClip(geometric.GetAddressOf())) || FAILED(geometric.As(&clip)))
                goto done;
            if ((scene.flags & TRIMMED) && FAILED(geometry->put_TrimEnd(0.25f))) goto done;
            if (!(scene.flags & NO_GEOMETRY) && FAILED(geometric->put_Geometry(geometry.Get()))) goto done;
        }
        else if (FAILED(compositor->CreateInsetClipWithInsets(4.0f, 3.0f, 8.0f, 5.0f, inset.GetAddressOf())) ||
                FAILED(inset.As(&clip))) goto done;
        if (FAILED(clip.As(&clip2)) || FAILED(clip2->put_AnchorPoint(scene.anchor)) ||
                FAILED(clip2->put_CenterPoint(scene.center)) || FAILED(clip2->put_Offset(scene.offset)) ||
                FAILED(clip2->put_Scale(scene.scale)) || FAILED(clip2->put_RotationAngleInDegrees(scene.degrees)) ||
                FAILED(clip2->put_TransformMatrix(scene.matrix)) || FAILED(visual->put_Clip(clip.Get()))) goto done;
        if ((scene.flags & CHILD) && (FAILED(compositor->CreateSpriteVisual(child.GetAddressOf())) ||
                FAILED(child.As(&child_visual)) || FAILED(child_visual->put_Size({20.0f, 60.0f})) ||
                FAILED(compositor->CreateColorBrushWithColor({255, 0, 0, 255}, child_fill.GetAddressOf())) ||
                FAILED(child_fill.As(&child_brush)) || FAILED(child->put_Brush(child_brush.Get())) ||
                FAILED(container->get_Children(sprite_children.GetAddressOf())) ||
                FAILED(sprite_children->InsertAtTop(child_visual.Get())))) goto done;
        if (scene.flags & SHADOW)
        {
            ComPtr<ICompositor2> compositor2;
            ComPtr<ISpriteVisual2> sprite2;
            ComPtr<IDropShadow> shadow;
            ComPtr<ICompositionShadow> base;

            if (FAILED(ComPtr<ICompositor>(compositor).As(&compositor2)) || FAILED(sprite.As(&sprite2)) ||
                    FAILED(compositor2->CreateDropShadow(shadow.GetAddressOf())) || FAILED(shadow.As(&base)) ||
                    FAILED(shadow->put_BlurRadius(0.0f)) || FAILED(shadow->put_Offset({12.0f, 10.0f, 0.0f})) ||
                    FAILED(sprite2->put_Shadow(base.Get()))) goto done;
        }
        if (FAILED(controller->Commit())) goto done;
        if (scene.property)
        {
            HRESULT hr = animate(compositor, clip.Get(), scene.property, scene.value);
            printf("case=animate-%s hr=%#lx\n", scene.name, hr);
            if (FAILED(controller->Commit())) goto done;
        }
        if (scene.flags & (CLOSED | REPLACED))
        {
            pump(100);
            if ((scene.flags & CLOSED) && (FAILED(clip.As(&closable)) || FAILED(closable->Close()))) goto done;
            if ((scene.flags & REPLACED) && FAILED(geometric->put_Geometry(nullptr))) goto done;
            if (FAILED(controller->Commit())) goto done;
        }
        pump(150);
        if (!capture(window, pixels)) goto done;
        show_area(scene.name, pixels, !(scene.flags & (NO_PATH | TRIMMED)));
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
        ComPtr<ICompositor5> compositor5;
        ComPtr<ICompositor6> compositor6;
        ComPtr<ICompositionPath> path;

        hr = CreateDispatcherQueueController(options, queue.GetAddressOf());
        if (SUCCEEDED(hr)) hr = WindowsCreateString(class_name, ARRAYSIZE(class_name) - 1, &name);
        if (SUCCEEDED(hr)) hr = RoActivateInstance(name, instance.GetAddressOf());
        WindowsDeleteString(name);
        if (SUCCEEDED(hr)) hr = instance.As(&controller);
        if (SUCCEEDED(hr)) hr = controller->get_Compositor(compositor.GetAddressOf());
        if (SUCCEEDED(hr)) hr = compositor.As(&compositor5);
        if (SUCCEEDED(hr)) hr = compositor.As(&compositor6);
        if (SUCCEEDED(hr)) hr = create_path(path.GetAddressOf());
        printf("case=compositor hr=%#lx\n", hr);
        if (FAILED(hr)) return 1;
        object_state(compositor.Get(), compositor5.Get(), compositor6.Get(), path.Get());

        HWND window = CreateWindowExW(WS_EX_TOPMOST, L"STATIC", L"Composition clip control",
                WS_POPUP | SS_WHITERECT, 20, 20, window_width, window_height, nullptr, nullptr,
                GetModuleHandleW(nullptr), nullptr);
        if (!window) return 1;
        ShowWindow(window, SW_SHOWNOACTIVATE);
        UpdateWindow(window);
        pump(100);
        if (!render(compositor.Get(), compositor5.Get(), compositor6.Get(), controller.Get(), path.Get(), window))
            failed = true;
        printf("case=finished failed=%d\n", failed);
        DestroyWindow(window);
    }
    RoUninitialize();
    return failed;
}
