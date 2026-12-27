#include <windows.h>
#include <roapi.h>
#include <windows.ui.composition.h>
#include <windows.ui.composition.core.h>
#include <windows.ui.composition.desktop.h>
#include <windows.ui.composition.interop.h>
#include <windows.graphics.effects.h>
#include <windows.graphics.effects.interop.h>
#include <DispatcherQueue.h>
#include <d2d1_1.h>
#include <d2d1effects.h>
#include <d3d11.h>
#include <wrl.h>
#include <initializer_list>
#include <stdio.h>
#include <string.h>

using namespace ABI::Windows::UI::Composition;
using namespace Microsoft::WRL;
using ABI::Windows::Foundation::IClosable;
using ABI::Windows::Foundation::IPropertyValue;
using ABI::Windows::Foundation::IPropertyValueStatics;
using ABI::Windows::Graphics::Effects::IGraphicsEffect;
using ABI::Windows::Graphics::Effects::IGraphicsEffectSource;
using ABI::Windows::Graphics::Effects::IGraphicsEffectD2D1Interop;
using ABI::Windows::Graphics::Effects::GRAPHICS_EFFECT_PROPERTY_MAPPING;
using ABI::Windows::Foundation::TimeSpan;
using ABI::Windows::Foundation::Numerics::Matrix3x2;
using ABI::Windows::Foundation::Numerics::Vector2;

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

static bool painted(const DWORD *pixels)
{
    for (int i = 0; i < window_width * window_height; ++i)
        if ((pixels[i] & 0xffffff) != 0xffffff) return true;
    return false;
}

static HRESULT animate(ICompositor *compositor, ICompositionSurfaceBrush *brush, const WCHAR *property, FLOAT value)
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
    if (SUCCEEDED(hr)) hr = ComPtr<ICompositionSurfaceBrush>(brush).As(&object);
    if (SUCCEEDED(hr)) hr = WindowsCreateString(property, static_cast<UINT32>(wcslen(property)), &name);
    if (SUCCEEDED(hr)) hr = object->StartAnimation(name, animation.Get());
    WindowsDeleteString(name);
    return hr;
}

static HRESULT create_graphics(ICompositor *compositor, ICompositionGraphicsDevice **result)
{
    ComPtr<ICompositorInterop> interop;
    ComPtr<ID2D1Device> d2d;
    ComPtr<ID3D11Device> d3d;
    ComPtr<IDXGIDevice> dxgi;
    HRESULT hr = ComPtr<ICompositor>(compositor).As(&interop);

    if (SUCCEEDED(hr)) hr = D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_WARP, nullptr, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
            nullptr, 0, D3D11_SDK_VERSION, d3d.GetAddressOf(), nullptr, nullptr);
    if (SUCCEEDED(hr)) hr = d3d.As(&dxgi);
    if (SUCCEEDED(hr)) hr = D2D1CreateDevice(dxgi.Get(), nullptr, d2d.GetAddressOf());
    return SUCCEEDED(hr) ? interop->CreateGraphicsDevice(d2d.Get(), result) : hr;
}

/* Four 16x12 blocks: red and blue above green and black. */
static HRESULT create_surface(ICompositor *compositor, ICompositionSurface **result)
{
    static const D2D1_COLOR_F colors[] = {{1, 0, 0, 1}, {0, 0, 1, 1}, {0, 1, 0, 1}, {0, 0, 0, 1}};
    ComPtr<ICompositionGraphicsDevice> graphics;
    ComPtr<ICompositionDrawingSurface> surface;
    ComPtr<ICompositionDrawingSurfaceInterop> drawing;
    ComPtr<ID2D1DeviceContext> context;
    POINT offset = {};
    HRESULT hr = create_graphics(compositor, graphics.GetAddressOf());

    if (SUCCEEDED(hr)) hr = graphics->CreateDrawingSurface({32.0f, 24.0f},
            ABI::Windows::Graphics::DirectX::DirectXPixelFormat_B8G8R8A8UIntNormalized,
            ABI::Windows::Graphics::DirectX::DirectXAlphaMode_Premultiplied, surface.GetAddressOf());
    if (SUCCEEDED(hr)) hr = surface.As(&drawing);
    if (SUCCEEDED(hr)) hr = drawing->BeginDraw(nullptr, IID_PPV_ARGS(context.GetAddressOf()), &offset);
    if (FAILED(hr)) return hr;
    context->SetTransform(D2D1::Matrix3x2F::Translation(static_cast<FLOAT>(offset.x), static_cast<FLOAT>(offset.y)));
    for (int i = 0; i < 4; ++i)
    {
        const FLOAT left = i % 2 * 16.0f, top = i / 2 * 12.0f;
        ComPtr<ID2D1SolidColorBrush> brush;
        if (FAILED(hr = context->CreateSolidColorBrush(colors[i], brush.GetAddressOf()))) break;
        context->FillRectangle(D2D1::RectF(left, top, left + 16.0f, top + 12.0f), brush.Get());
    }
    context.Reset();
    HRESULT end = drawing->EndDraw();
    if (SUCCEEDED(hr)) hr = end;
    return SUCCEEDED(hr) ? surface.CopyTo(result) : hr;
}

static void object_state(ICompositor *compositor)
{
    ComPtr<ICompositionSurfaceBrush> brush;
    ComPtr<ICompositionSurfaceBrush2> brush2;
    ComPtr<IClosable> closable;
    Vector2 vector = {-1, -1};
    Matrix3x2 matrix = {};
    FLOAT value = -1;
    HRESULT hr = compositor->CreateSurfaceBrush(brush.GetAddressOf());

    printf("case=create-brush hr=%#lx object=%d\n", hr, brush != nullptr);
    if (!brush) return;
    query(brush.Get(), "brush-second", __uuidof(ICompositionSurfaceBrush2));
    query(brush.Get(), "brush-third", __uuidof(ICompositionSurfaceBrush3));
    if (FAILED(brush.As(&brush2))) return;
    printf("case=brush-identity same=%d\n", same(brush.Get(), brush2.Get()));
    hr = brush2->get_AnchorPoint(&vector);
    printf("case=brush-anchor hr=%#lx value=%g,%g\n", hr, vector.X, vector.Y);
    hr = brush2->get_CenterPoint(&vector);
    printf("case=brush-center hr=%#lx value=%g,%g\n", hr, vector.X, vector.Y);
    hr = brush2->get_Offset(&vector);
    printf("case=brush-offset hr=%#lx value=%g,%g\n", hr, vector.X, vector.Y);
    hr = brush2->get_Scale(&vector);
    printf("case=brush-scale hr=%#lx value=%g,%g\n", hr, vector.X, vector.Y);
    hr = brush2->get_RotationAngle(&value);
    printf("case=brush-angle hr=%#lx value=%g\n", hr, value);
    hr = brush2->get_TransformMatrix(&matrix);
    printf("case=brush-matrix hr=%#lx value=%g,%g,%g,%g,%g,%g\n", hr, matrix.M11, matrix.M12,
            matrix.M21, matrix.M22, matrix.M31, matrix.M32);
    hr = brush2->put_RotationAngleInDegrees(90.0f);
    brush2->get_RotationAngle(&value);
    printf("case=brush-degrees-set hr=%#lx value=%.4f\n", hr, value);
    hr = brush2->put_RotationAngle(1.0f);
    brush2->get_RotationAngleInDegrees(&value);
    printf("case=brush-radians-set hr=%#lx value=%.3f\n", hr, value);
    hr = brush2->put_Offset({-4.5f, 3});
    brush2->get_Offset(&vector);
    printf("case=brush-offset-set hr=%#lx value=%g,%g\n", hr, vector.X, vector.Y);
    for (const WCHAR *property : {L"Offset.X", L"Scale.Y", L"RotationAngle", L"HorizontalAlignmentRatio", L"Missing"})
        printf("case=animate-property name=%ls hr=%#lx\n", property, animate(compositor, brush.Get(), property, 1.0f));
    if (FAILED(brush.As(&closable))) return;
    hr = closable->Close();
    printf("case=closed-close hr=%#lx\n", hr);
    hr = brush2->get_Offset(&vector);
    printf("case=closed-offset hr=%#lx\n", hr);
    hr = brush2->put_Offset({1, 1});
    printf("case=closed-offset-set hr=%#lx\n", hr);
}

/* The visual covers 30,20 to 70,50. */
static void show_area(const char *scene, const DWORD *pixels)
{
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
    printf("case=render-%s area=%d,%d,%d,%d count=%d", scene, left, top, right, bottom, count);
    for (int y = 23; y < 50; y += 8)
        for (int x = 34; x < 70; x += 8) printf(" %06lx", pixels[y * window_width + x] & 0xffffff);
    printf("\n");
}

static bool render(ICompositor *compositor, Core::ICompositorController *controller,
        ICompositionSurface *surface, HWND window)
{
    static const Matrix3x2 identity = {1, 0, 0, 1, 0, 0}, double_x = {2, 0, 0, 1, 0, 0}, turn = {0, 1, -1, 0, 24, 0};
    static const CompositionStretch none = CompositionStretch_None, fill = CompositionStretch_Fill,
            uniform = CompositionStretch_Uniform;
    static const struct
    {
        const char *name;
        CompositionStretch stretch;
        FLOAT alignment;
        Vector2 anchor, center, offset, scale;
        FLOAT degrees;
        Matrix3x2 matrix;
        const WCHAR *property;
        FLOAT value;
    }
    scenes[] =
    {
        {"plain", none, 0, {}, {}, {}, {1, 1}, 0, identity, nullptr, 0},
        {"centered", none, 0.5f, {}, {}, {}, {1, 1}, 0, identity, nullptr, 0},
        {"fill", fill, 0, {}, {}, {}, {1, 1}, 0, identity, nullptr, 0},
        {"offset", none, 0, {}, {}, {4, 2}, {1, 1}, 0, identity, nullptr, 0},
        {"offset-negative", none, 0, {}, {}, {-8, -6}, {1, 1}, 0, identity, nullptr, 0},
        {"offset-out", none, 0, {}, {}, {20, 0}, {1, 1}, 0, identity, nullptr, 0},
        {"offset-centered", none, 0.5f, {}, {}, {4, 2}, {1, 1}, 0, identity, nullptr, 0},
        {"offset-fill", fill, 0, {}, {}, {-10, 6}, {1, 1}, 0, identity, nullptr, 0},
        {"offset-uniform", uniform, 0.5f, {}, {}, {4, -2}, {1, 1}, 0, identity, nullptr, 0},
        {"anchor", none, 0, {0.25f, 0.5f}, {}, {}, {1, 1}, 0, identity, nullptr, 0},
        {"anchor-fill", fill, 0, {0.25f, 0.5f}, {}, {}, {1, 1}, 0, identity, nullptr, 0},
        {"anchor-centered", none, 0.5f, {0.25f, 0.5f}, {}, {}, {1, 1}, 0, identity, nullptr, 0},
        {"scale", none, 0, {}, {}, {}, {0.5f, 1}, 0, identity, nullptr, 0},
        {"scale-center", none, 0, {}, {16, 12}, {}, {0.5f, 0.5f}, 0, identity, nullptr, 0},
        {"scale-center-aligned", none, 0.5f, {}, {16, 12}, {}, {0.5f, 1}, 0, identity, nullptr, 0},
        {"scale-aligned", none, 0.5f, {}, {}, {}, {0.5f, 1}, 0, identity, nullptr, 0},
        {"scale-offset", none, 0, {}, {}, {8, 4}, {0.5f, 1}, 0, identity, nullptr, 0},
        {"scale-anchor", none, 0, {0.25f, 0.4f}, {16, 12}, {}, {0.5f, 0.5f}, 0, identity, nullptr, 0},
        {"rotate", none, 0, {}, {16, 12}, {}, {1, 1}, 90, identity, nullptr, 0},
        {"rotate-scale", none, 0, {}, {16, 12}, {}, {0.5f, 1}, 90, identity, nullptr, 0},
        {"rotate-anchor", none, 0, {0.25f, 0.5f}, {16, 12}, {}, {1, 1}, 90, identity, nullptr, 0},
        {"rotate-fill", fill, 0, {}, {20, 15}, {}, {1, 1}, 90, identity, nullptr, 0},
        {"matrix", none, 0, {}, {}, {}, {1, 1}, 0, double_x, nullptr, 0},
        {"matrix-offset", none, 0, {}, {}, {4, 2}, {1, 1}, 0, double_x, nullptr, 0},
        {"matrix-aligned", none, 0.5f, {}, {}, {}, {0.5f, 1}, 0, double_x, nullptr, 0},
        {"matrix-center", none, 0, {}, {8, 4}, {}, {0.5f, 1}, 0, turn, nullptr, 0},
        {"matrix-anchor", none, 0, {0.25f, 0.5f}, {}, {}, {0.5f, 1}, 0, turn, nullptr, 0},
        {"matrix-singular", none, 0, {}, {}, {}, {0, 1}, 0, identity, nullptr, 0},
        {"animated-offset", none, 0, {}, {}, {}, {1, 1}, 0, identity, L"Offset.X", 6},
        {"animated-scale", none, 0, {}, {}, {}, {1, 1}, 0, identity, L"Scale.Y", 0.5f},
        {"animated-angle", none, 0, {}, {16, 12}, {}, {1, 1}, 0, identity, L"RotationAngleInDegrees", 90},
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
        ComPtr<IContainerVisual> root;
        ComPtr<IVisual> root_visual, visual;
        ComPtr<IVisualCollection> children;
        ComPtr<ISpriteVisual> sprite;
        ComPtr<ICompositionSurfaceBrush> brush;
        ComPtr<ICompositionSurfaceBrush2> brush2;
        ComPtr<ICompositionBrush> base;

        if (FAILED(compositor->CreateContainerVisual(root.GetAddressOf())) || FAILED(root.As(&root_visual)) ||
                FAILED(root->get_Children(children.GetAddressOf())) ||
                FAILED(compositor->CreateSpriteVisual(sprite.GetAddressOf())) || FAILED(sprite.As(&visual)) ||
                FAILED(compositor->CreateSurfaceBrushWithSurface(surface, brush.GetAddressOf())) ||
                FAILED(brush.As(&brush2)) || FAILED(brush.As(&base)) || FAILED(brush->put_Stretch(scene.stretch)) ||
                FAILED(brush->put_BitmapInterpolationMode(CompositionBitmapInterpolationMode_NearestNeighbor)) ||
                FAILED(brush->put_HorizontalAlignmentRatio(scene.alignment)) ||
                FAILED(brush->put_VerticalAlignmentRatio(scene.alignment)) ||
                FAILED(brush2->put_AnchorPoint(scene.anchor)) || FAILED(brush2->put_CenterPoint(scene.center)) ||
                FAILED(brush2->put_Offset(scene.offset)) || FAILED(brush2->put_Scale(scene.scale)) ||
                FAILED(brush2->put_RotationAngleInDegrees(scene.degrees)) ||
                FAILED(brush2->put_TransformMatrix(scene.matrix)) || FAILED(sprite->put_Brush(base.Get())) ||
                FAILED(root_visual->put_Size({128.0f, 96.0f})) || FAILED(visual->put_Size({40.0f, 30.0f})) ||
                FAILED(visual->put_Offset({30.0f, 20.0f, 0.0f})) || FAILED(children->InsertAtTop(visual.Get())) ||
                FAILED(target->put_Root(root_visual.Get())) || FAILED(controller->Commit())) goto done;
        if (scene.property)
        {
            HRESULT hr = animate(compositor, brush.Get(), scene.property, scene.value);
            printf("case=animate-%s hr=%#lx\n", scene.name, hr);
            if (FAILED(controller->Commit())) goto done;
        }
        pump(150);
        if (!capture(window, pixels)) goto done;
        /* The first picture of a new window can take longer. */
        for (int attempt = 0; &scene == scenes && !painted(pixels) && attempt < 50; ++attempt)
        {
            pump(100);
            if (!capture(window, pixels)) goto done;
        }
        show_area(scene.name, pixels);
    }
    success = true;

done:
    target->put_Root(nullptr);
    controller->Commit();
    return success;
}

/* Property names for an effect factory. */
class StringIterator : public RuntimeClass<ABI::Windows::Foundation::Collections::IIterator<HSTRING>>
{
    InspectableClass(L"Soda.StringIterator", BaseTrust)

public:
    StringIterator(const WCHAR *const *strings, UINT count) : strings(strings), count(count) {}
    IFACEMETHODIMP get_Current(HSTRING *value) override
    {
        if (index >= count) return E_BOUNDS;
        return WindowsCreateString(strings[index], static_cast<UINT32>(wcslen(strings[index])), value);
    }
    IFACEMETHODIMP get_HasCurrent(boolean *value) override { *value = index < count; return S_OK; }
    IFACEMETHODIMP MoveNext(boolean *value) override { ++index; return get_HasCurrent(value); }

private:
    const WCHAR *const *strings;
    UINT count, index = 0;
};

class StringList : public RuntimeClass<ABI::Windows::Foundation::Collections::IIterable<HSTRING>>
{
    InspectableClass(L"Soda.StringList", BaseTrust)

public:
    StringList(const WCHAR *const *strings, UINT count) : strings(strings), count(count) {}
    IFACEMETHODIMP First(ABI::Windows::Foundation::Collections::IIterator<HSTRING> **value) override
    {
        auto iterator = Make<StringIterator>(strings, count);
        return iterator ? iterator.CopyTo(value) : E_OUTOFMEMORY;
    }

private:
    const WCHAR *const *strings;
    UINT count;
};

/* Cross-fades two brushes: the second amount is animated, and an expression derives the first one from it. */
class CrossfadeEffect : public RuntimeClass<RuntimeClassFlags<WinRtClassicComMix>, IGraphicsEffect,
        IGraphicsEffectSource, IGraphicsEffectD2D1Interop>
{
    InspectableClass(L"Soda.CrossfadeEffect", BaseTrust)

public:
    HRESULT RuntimeClassInitialize(IPropertyValueStatics *statics, IGraphicsEffectSource *first, IGraphicsEffectSource *second)
    {
        values = statics;
        sources[0] = first;
        sources[1] = second;
        return S_OK;
    }
    IFACEMETHODIMP get_Name(HSTRING *name) override { return WindowsCreateString(L"Crossfade", 9, name); }
    IFACEMETHODIMP put_Name(HSTRING) override { return S_OK; }
    IFACEMETHODIMP GetEffectId(GUID *id) override { *id = CLSID_D2D1ArithmeticComposite; return S_OK; }
    IFACEMETHODIMP GetNamedPropertyMapping(LPCWSTR name, UINT *index, GRAPHICS_EFFECT_PROPERTY_MAPPING *mapping) override
    {
        *index = D2D1_ARITHMETICCOMPOSITE_PROP_COEFFICIENTS;
        if (!wcscmp(name, L"Source1Amount"))
            *mapping = ABI::Windows::Graphics::Effects::GRAPHICS_EFFECT_PROPERTY_MAPPING_VECTORY;
        else if (!wcscmp(name, L"Source2Amount"))
            *mapping = ABI::Windows::Graphics::Effects::GRAPHICS_EFFECT_PROPERTY_MAPPING_VECTORZ;
        else return E_INVALIDARG;
        return S_OK;
    }
    IFACEMETHODIMP GetPropertyCount(UINT *count) override { *count = 2; return S_OK; }
    IFACEMETHODIMP GetProperty(UINT index, IPropertyValue **value) override
    {
        FLOAT coefficients[] = {0, 1, 0, 0};
        ComPtr<IInspectable> object;
        HRESULT hr = index == D2D1_ARITHMETICCOMPOSITE_PROP_COEFFICIENTS
                ? values->CreateSingleArray(ARRAYSIZE(coefficients), coefficients, object.GetAddressOf())
                : values->CreateBoolean(FALSE, object.GetAddressOf());
        return SUCCEEDED(hr) ? object.CopyTo(value) : hr;
    }
    IFACEMETHODIMP GetSource(UINT index, IGraphicsEffectSource **source) override { return sources[index].CopyTo(source); }
    IFACEMETHODIMP GetSourceCount(UINT *count) override { *count = 2; return S_OK; }

private:
    ComPtr<IPropertyValueStatics> values;
    ComPtr<IGraphicsEffectSource> sources[2];
};

static HRESULT factory(const WCHAR *name, REFIID iid, void **result)
{
    HSTRING string;
    HRESULT hr = WindowsCreateString(name, static_cast<UINT32>(wcslen(name)), &string);

    if (FAILED(hr)) return hr;
    hr = RoGetActivationFactory(string, iid, result);
    WindowsDeleteString(string);
    return hr;
}

static HRESULT start_animation(ICompositionObject *object, const WCHAR *property, ICompositionAnimation *animation)
{
    HSTRING name;
    HRESULT hr = WindowsCreateString(property, static_cast<UINT32>(wcslen(property)), &name);

    if (FAILED(hr)) return hr;
    hr = object->StartAnimation(name, animation);
    WindowsDeleteString(name);
    return hr;
}

static HRESULT create_crossfade(ICompositor *compositor, ICompositionEffectBrush **result)
{
    static const WCHAR *const properties[] = {L"Crossfade.Source1Amount", L"Crossfade.Source2Amount"};
    static const WCHAR *const names[] = {L"First", L"Second"};
    static const ABI::Windows::UI::Color colors[] = {{255, 255, 0, 0}, {255, 0, 0, 255}};
    ComPtr<ICompositionEffectSourceParameterFactory> parameters;
    ComPtr<IPropertyValueStatics> values;
    ComPtr<IGraphicsEffectSource> sources[2];
    ComPtr<ICompositionEffectFactory> effects;
    ComPtr<ICompositionEffectBrush> brush;
    ComPtr<CrossfadeEffect> effect;
    HSTRING string;
    HRESULT hr = factory(L"Windows.UI.Composition.CompositionEffectSourceParameter", IID_PPV_ARGS(parameters.GetAddressOf()));

    if (SUCCEEDED(hr)) hr = factory(L"Windows.Foundation.PropertyValue", IID_PPV_ARGS(values.GetAddressOf()));
    for (int i = 0; i < 2 && SUCCEEDED(hr); ++i)
    {
        ComPtr<ICompositionEffectSourceParameter> parameter;

        if (FAILED(hr = WindowsCreateString(names[i], static_cast<UINT32>(wcslen(names[i])), &string))) return hr;
        hr = parameters->Create(string, parameter.GetAddressOf());
        WindowsDeleteString(string);
        if (SUCCEEDED(hr)) hr = parameter.As(&sources[i]);
    }
    if (SUCCEEDED(hr)) hr = MakeAndInitialize<CrossfadeEffect>(effect.GetAddressOf(), values.Get(), sources[0].Get(), sources[1].Get());
    if (FAILED(hr)) return hr;

    auto list = Make<StringList>(properties, static_cast<UINT>(ARRAYSIZE(properties)));
    if (!list) return E_OUTOFMEMORY;
    if (FAILED(hr = compositor->CreateEffectFactoryWithProperties(effect.Get(), list.Get(), effects.GetAddressOf()))) return hr;
    if (FAILED(hr = effects->CreateBrush(brush.GetAddressOf()))) return hr;
    for (int i = 0; i < 2; ++i)
    {
        ComPtr<ICompositionColorBrush> color;
        ComPtr<ICompositionBrush> source;

        if (FAILED(hr = compositor->CreateColorBrushWithColor(colors[i], color.GetAddressOf()))) return hr;
        if (FAILED(hr = color.As(&source))) return hr;
        if (FAILED(hr = WindowsCreateString(names[i], static_cast<UINT32>(wcslen(names[i])), &string))) return hr;
        hr = brush->SetSourceParameter(string, source.Get());
        WindowsDeleteString(string);
        if (FAILED(hr)) return hr;
    }
    return brush.CopyTo(result);
}

static HRESULT crossfade(ICompositor *compositor, ICompositionEffectBrush *brush, FLOAT amount, bool expression)
{
    static const WCHAR text[] = L"1-CompObj.Crossfade.Source2Amount";
    ComPtr<IScalarKeyFrameAnimation> scalar;
    ComPtr<IExpressionAnimation> formula;
    ComPtr<IKeyFrameAnimation> key_frame;
    ComPtr<ICompositionAnimation> animation, derived;
    ComPtr<ICompositionObject> object;
    HSTRING string;
    HRESULT hr = ComPtr<ICompositionEffectBrush>(brush).As(&object);

    if (SUCCEEDED(hr)) hr = compositor->CreateScalarKeyFrameAnimation(scalar.GetAddressOf());
    if (SUCCEEDED(hr)) hr = scalar->InsertKeyFrame(0.0f, 0.0f);
    if (SUCCEEDED(hr)) hr = scalar->InsertKeyFrame(1.0f, amount);
    if (SUCCEEDED(hr)) hr = scalar.As(&key_frame);
    if (SUCCEEDED(hr)) hr = key_frame->put_Duration(TimeSpan{10000});
    if (SUCCEEDED(hr)) hr = scalar.As(&animation);
    if (SUCCEEDED(hr)) hr = start_animation(object.Get(), L"Crossfade.Source2Amount", animation.Get());
    if (FAILED(hr) || !expression) return hr;

    if (FAILED(hr = WindowsCreateString(text, ARRAYSIZE(text) - 1, &string))) return hr;
    hr = compositor->CreateExpressionAnimationWithExpression(string, formula.GetAddressOf());
    WindowsDeleteString(string);
    if (SUCCEEDED(hr)) hr = formula.As(&derived);
    if (FAILED(hr) || FAILED(hr = WindowsCreateString(L"CompObj", 7, &string))) return hr;
    hr = derived->SetReferenceParameter(string, object.Get());
    WindowsDeleteString(string);
    return SUCCEEDED(hr) ? start_animation(object.Get(), L"Crossfade.Source1Amount", derived.Get()) : hr;
}

static bool render_crossfade(ICompositor *compositor, Core::ICompositorController *controller, HWND window)
{
    static const struct { const char *name; FLOAT amount; bool animate, expression; } scenes[] =
    {
        {"effect", 0, false, false},
        {"effect-animated", 1, true, true},
        {"effect-second-only", 1, true, false},
        {"effect-back", 0, true, true},
    };
    static DWORD pixels[window_width * window_height];
    ComPtr<Desktop::ICompositorDesktopInterop> desktop;
    ComPtr<Desktop::IDesktopWindowTarget> desktop_target;
    ComPtr<ICompositionTarget> target;

    if (FAILED(ComPtr<ICompositor>(compositor).As(&desktop)) ||
            FAILED(desktop->CreateDesktopWindowTarget(window, TRUE, desktop_target.GetAddressOf())) ||
            FAILED(desktop_target.As(&target))) return false;
    for (const auto &scene : scenes)
    {
        ComPtr<ICompositionEffectBrush> brush;
        ComPtr<ICompositionObject> object;
        ComPtr<ICompositionBrush> base;
        ComPtr<ISpriteVisual> sprite;
        ComPtr<IContainerVisual> root;
        ComPtr<IVisualCollection> children;
        ComPtr<IVisual> root_visual, visual;
        HRESULT hr = create_crossfade(compositor, brush.GetAddressOf());

        printf("case=%s-create hr=%#lx\n", scene.name, hr);
        if (FAILED(hr) || FAILED(brush.As(&base)) || FAILED(brush.As(&object)) ||
                FAILED(compositor->CreateContainerVisual(root.GetAddressOf())) || FAILED(root.As(&root_visual)) ||
                FAILED(root->get_Children(children.GetAddressOf())) ||
                FAILED(compositor->CreateSpriteVisual(sprite.GetAddressOf())) || FAILED(sprite.As(&visual)) ||
                FAILED(sprite->put_Brush(base.Get())) || FAILED(root_visual->put_Size({128.0f, 96.0f})) ||
                FAILED(visual->put_Size({40.0f, 30.0f})) || FAILED(visual->put_Offset({30.0f, 20.0f, 0.0f})) ||
                FAILED(children->InsertAtTop(visual.Get())) || FAILED(target->put_Root(root_visual.Get()))) return false;
        if (scene.animate)
            printf("case=%s-start hr=%#lx\n", scene.name, crossfade(compositor, brush.Get(), scene.amount, scene.expression));
        if (FAILED(controller->Commit())) return false;
        pump(200);
        if (!capture(window, pixels)) return false;
        show_area(scene.name, pixels);
    }
    target->put_Root(nullptr);
    controller->Commit();
    return true;
}

/* Runs a list of steps on a 40x30 surface. The first character is the operation: (B)egin, (S)uspend, (R)esume,
 * (E)nd or (D)raw, in lower case for a second surface. The next two are the area and the colour to fill. */
static HRESULT run_updates(ICompositor *compositor, bool tiled, const char *name, const char *steps,
        ICompositionSurface **result)
{
    static const RECT areas[] = {{0, 0, 40, 30}, {4, 4, 28, 20}, {16, 10, 36, 26}, {0, 0, 16, 30}, {16, 0, 40, 30}};
    struct update
    {
        ComPtr<ID2D1DeviceContext> context;
        RECT rect;
        POINT offset;
    }
    updates[2][8];
    ComPtr<ICompositionDrawingSurfaceInterop> drawing[2];
    ComPtr<ICompositionGraphicsDevice2> graphics2;
    ComPtr<ICompositionGraphicsDevice> graphics;
    ComPtr<ICompositionSurface> surfaces[2];
    int count[2] = {};
    HRESULT hr = create_graphics(compositor, graphics.GetAddressOf());

    if (SUCCEEDED(hr)) hr = graphics.As(&graphics2);
    for (int i = 0; i < 2 && SUCCEEDED(hr); ++i)
    {
        ComPtr<ICompositionVirtualDrawingSurface> virtual_surface;
        ComPtr<ICompositionDrawingSurface> surface;

        if (tiled)
        {
            hr = graphics2->CreateVirtualDrawingSurface({40, 30},
                    ABI::Windows::Graphics::DirectX::DirectXPixelFormat_B8G8R8A8UIntNormalized,
                    ABI::Windows::Graphics::DirectX::DirectXAlphaMode_Premultiplied, virtual_surface.GetAddressOf());
            if (SUCCEEDED(hr)) hr = virtual_surface.As(&surfaces[i]);
        }
        else
        {
            hr = graphics->CreateDrawingSurface({40.0f, 30.0f},
                    ABI::Windows::Graphics::DirectX::DirectXPixelFormat_B8G8R8A8UIntNormalized,
                    ABI::Windows::Graphics::DirectX::DirectXAlphaMode_Premultiplied, surface.GetAddressOf());
            if (SUCCEEDED(hr)) hr = surface.As(&surfaces[i]);
        }
        if (SUCCEEDED(hr)) hr = surfaces[i].As(&drawing[i]);
    }
    if (FAILED(hr)) return hr;

    for (const char *step = steps; *step; step += strcspn(step, " "), step += *step == ' ')
    {
        const int second = *step >= 'a', length = static_cast<int>(strcspn(step, " "));
        const char operation = static_cast<char>(second ? *step - 'a' + 'A' : *step);
        struct update *update = &updates[second][count[second]];

        if (operation == 'B')
        {
            update->rect = areas[step[1] - '0'];
            hr = drawing[second]->BeginDraw(&update->rect, IID_PPV_ARGS(update->context.GetAddressOf()), &update->offset);
            if (SUCCEEDED(hr)) ++count[second];
        }
        else if (operation == 'S') hr = drawing[second]->SuspendDraw();
        else if (operation == 'R') hr = drawing[second]->ResumeDraw();
        else if (operation == 'E')
        {
            hr = drawing[second]->EndDraw();
            if (SUCCEEDED(hr) && count[second]) updates[second][--count[second]].context.Reset();
        }
        else hr = count[second] ? S_OK : E_FAIL;
        if (operation == 'D') update = &updates[second][max(count[second] - 1, 0)];
        if (SUCCEEDED(hr) && (operation == 'B' || operation == 'D') && step[2] != '-')
        {
            const RECT area = areas[step[1] - '0'];
            const FLOAT x = static_cast<FLOAT>(update->offset.x - update->rect.left);
            const FLOAT y = static_cast<FLOAT>(update->offset.y - update->rect.top);
            ComPtr<ID2D1SolidColorBrush> brush;

            hr = update->context->CreateSolidColorBrush(D2D1::ColorF(step[2] == 'r', step[2] == 'g', step[2] == 'b'),
                    brush.GetAddressOf());
            update->context->SetTransform(D2D1::Matrix3x2F::Translation(x, y));
            if (SUCCEEDED(hr)) update->context->FillRectangle(D2D1::RectF(static_cast<FLOAT>(area.left),
                    static_cast<FLOAT>(area.top), static_cast<FLOAT>(area.right), static_cast<FLOAT>(area.bottom)), brush.Get());
        }
        printf("case=updates-%s-%s step=%.*s hr=%#lx\n", tiled ? "virtual" : "regular", name, length, step, hr);
    }
    return surfaces[0].CopyTo(result);
}

static bool render_updates(ICompositor *compositor, Core::ICompositorController *controller, HWND window)
{
    static const struct { const char *name, *steps; } scenes[] =
    {
        {"twice", "B0r E B1g E"},
        {"open", "B0r B1g E E"},
        {"nested", "B0r S B1g E E"},
        {"nested-last", "B0r S B1g E"},
        {"nested-resume", "B0r S B1g E R D2b E"},
        {"nested-suspended", "B0r S B1g S B2b E E E"},
        {"nested-all-suspended", "B0r S B1g S B2b S E E E"},
        {"nested-two-ends", "B0r S B1g S B2b S E E"},
        {"nested-resume-each", "B0r S B1g S R D2b E R E"},
        {"nested-resume-open", "B0r S B1g R E E"},
        {"nested-unpainted", "B0r S B1- E E"},
        {"adjacent", "B3r S B4g S E E"},
        {"suspended-end", "B0r S E"},
        {"suspended-twice", "B0r S S E"},
        {"other-open", "B0r b0g E e"},
        {"other-suspended", "B0r S b0g E e"},
        {"other-resume", "B0r S b0g R s R D1b E e"},
    };
    static DWORD pixels[window_width * window_height];
    ComPtr<Desktop::ICompositorDesktopInterop> desktop;
    ComPtr<Desktop::IDesktopWindowTarget> desktop_target;
    ComPtr<ICompositionTarget> target;

    if (FAILED(ComPtr<ICompositor>(compositor).As(&desktop)) ||
            FAILED(desktop->CreateDesktopWindowTarget(window, TRUE, desktop_target.GetAddressOf())) ||
            FAILED(desktop_target.As(&target))) return false;
    for (int tiled = 0; tiled < 2; ++tiled)
    {
        for (const auto &scene : scenes)
        {
            ComPtr<ICompositionSurfaceBrush> brush;
            ComPtr<ICompositionSurface> surface;
            ComPtr<IVisualCollection> children;
            ComPtr<IVisual> root_visual, visual;
            ComPtr<ICompositionBrush> base;
            ComPtr<IContainerVisual> root;
            ComPtr<ISpriteVisual> sprite;
            char name[64];

            if (FAILED(run_updates(compositor, tiled != 0, scene.name, scene.steps, surface.GetAddressOf())) ||
                    FAILED(compositor->CreateSurfaceBrushWithSurface(surface.Get(), brush.GetAddressOf())) ||
                    FAILED(brush->put_Stretch(CompositionStretch_None)) || FAILED(brush.As(&base)) ||
                    FAILED(brush->put_BitmapInterpolationMode(CompositionBitmapInterpolationMode_NearestNeighbor)) ||
                    FAILED(compositor->CreateContainerVisual(root.GetAddressOf())) || FAILED(root.As(&root_visual)) ||
                    FAILED(root->get_Children(children.GetAddressOf())) ||
                    FAILED(compositor->CreateSpriteVisual(sprite.GetAddressOf())) || FAILED(sprite.As(&visual)) ||
                    FAILED(sprite->put_Brush(base.Get())) || FAILED(root_visual->put_Size({128.0f, 96.0f})) ||
                    FAILED(visual->put_Size({40.0f, 30.0f})) || FAILED(visual->put_Offset({30.0f, 20.0f, 0.0f})) ||
                    FAILED(children->InsertAtTop(visual.Get())) || FAILED(target->put_Root(root_visual.Get())) ||
                    FAILED(controller->Commit())) return false;
            pump(150);
            if (!capture(window, pixels)) return false;
            sprintf_s(name, "updates-%s-%s", tiled ? "virtual" : "regular", scene.name);
            show_area(name, pixels);
        }
    }
    target->put_Root(nullptr);
    controller->Commit();
    return true;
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
        ComPtr<ICompositionSurface> surface;

        hr = CreateDispatcherQueueController(options, queue.GetAddressOf());
        if (SUCCEEDED(hr)) hr = WindowsCreateString(class_name, ARRAYSIZE(class_name) - 1, &name);
        if (SUCCEEDED(hr)) hr = RoActivateInstance(name, instance.GetAddressOf());
        WindowsDeleteString(name);
        if (SUCCEEDED(hr)) hr = instance.As(&controller);
        if (SUCCEEDED(hr)) hr = controller->get_Compositor(compositor.GetAddressOf());
        if (SUCCEEDED(hr)) hr = create_surface(compositor.Get(), surface.GetAddressOf());
        printf("case=compositor hr=%#lx\n", hr);
        if (FAILED(hr)) return 1;
        object_state(compositor.Get());

        HWND window = CreateWindowExW(WS_EX_TOPMOST, L"STATIC", L"Composition brush control",
                WS_POPUP | SS_WHITERECT, 20, 20, window_width, window_height, nullptr, nullptr,
                GetModuleHandleW(nullptr), nullptr);
        if (!window) return 1;
        ShowWindow(window, SW_SHOWNOACTIVATE);
        UpdateWindow(window);
        pump(100);
        if (!render(compositor.Get(), controller.Get(), surface.Get(), window)) failed = true;
        if (!render_crossfade(compositor.Get(), controller.Get(), window)) failed = true;
        if (!render_updates(compositor.Get(), controller.Get(), window)) failed = true;
        printf("case=finished failed=%d\n", failed);
        DestroyWindow(window);
    }
    RoUninitialize();
    return failed;
}
