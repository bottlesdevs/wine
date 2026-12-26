#include <windows.h>
#include <d2d1.h>
#include <math.h>
#include <stdio.h>

static int failures;

#define CHECK(condition) do { if (!(condition)) { printf("line %d: %s failed\n", __LINE__, #condition); ++failures; } } while (0)

struct Recorder : public ID2D1SimplifiedGeometrySink
{
    ID2D1GeometrySink *sink;
    unsigned int fill_modes, figures, closed, beziers;
    D2D1_FILL_MODE fill_mode;
    bool filled;

    explicit Recorder(ID2D1GeometrySink *target)
        : sink(target), fill_modes(0), figures(0), closed(0), beziers(0), fill_mode(D2D1_FILL_MODE_ALTERNATE), filled(false) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID, void **) { return E_NOINTERFACE; }
    ULONG STDMETHODCALLTYPE AddRef() { return 2; }
    ULONG STDMETHODCALLTYPE Release() { return 1; }
    void STDMETHODCALLTYPE SetFillMode(D2D1_FILL_MODE mode) { ++fill_modes; fill_mode = mode; sink->SetFillMode(mode); }
    void STDMETHODCALLTYPE SetSegmentFlags(D2D1_PATH_SEGMENT flags) { sink->SetSegmentFlags(flags); }
    void STDMETHODCALLTYPE BeginFigure(D2D1_POINT_2F start, D2D1_FIGURE_BEGIN begin)
    {
        /* Windows also gives lines without an area, where the sources only touch. */
        filled = begin == D2D1_FIGURE_BEGIN_FILLED;
        figures += filled;
        sink->BeginFigure(start, begin);
    }
    void STDMETHODCALLTYPE AddLines(const D2D1_POINT_2F *points, UINT32 count) { sink->AddLines(points, count); }
    void STDMETHODCALLTYPE AddBeziers(const D2D1_BEZIER_SEGMENT *segments, UINT32 count)
    {
        beziers += count;
        sink->AddBeziers(segments, count);
    }
    void STDMETHODCALLTYPE EndFigure(D2D1_FIGURE_END end) { closed += filled && end == D2D1_FIGURE_END_CLOSED; sink->EndFigure(end); }
    HRESULT STDMETHODCALLTYPE Close() { return E_FAIL; }
};

static ID2D1Factory *factory;

struct Expected
{
    double area;
    unsigned int figures;
    const char *inside; /* one character for each probe */
};

static void combine(const char *name, ID2D1Geometry *a, ID2D1Geometry *b, D2D1_COMBINE_MODE mode,
        const D2D1_MATRIX_3X2_F *transform, const D2D1_POINT_2F *probes, const Expected &expected,
        float tolerance = 0.05f)
{
    ID2D1PathGeometry *path;
    ID2D1GeometrySink *sink;
    char inside[32] = {0};
    float area = -1.0f;
    HRESULT hr;

    CHECK(SUCCEEDED(factory->CreatePathGeometry(&path)));
    CHECK(SUCCEEDED(path->Open(&sink)));
    {
        Recorder recorder(sink);
        hr = a->CombineWithGeometry(b, mode, transform, tolerance, &recorder);
        CHECK(hr == S_OK);
        CHECK(recorder.figures == recorder.closed);
        CHECK(sink->Close() == S_OK);
        CHECK(path->ComputeArea(NULL, 0.05f, &area) == S_OK);
        for (unsigned int i = 0; expected.inside[i]; ++i)
        {
            BOOL contains = FALSE;
            CHECK(path->FillContainsPoint(probes[i], NULL, 0.05f, &contains) == S_OK);
            inside[i] = contains ? '1' : '0';
        }
        printf("%s mode %d: hr %#lx area %.3f figures %u fill mode %d beziers %u inside %s\n", name, mode,
                (unsigned long)hr, area, recorder.figures, recorder.fill_mode, recorder.beziers, inside);
        CHECK(fabs(area - expected.area) <= 0.01 * expected.area + 0.05);
        CHECK(!strcmp(inside, expected.inside));
        if (expected.figures != ~0u) CHECK(recorder.figures == expected.figures);
    }
    sink->Release();
    path->Release();
}

static ID2D1Geometry *rectangle(float left, float top, float right, float bottom)
{
    ID2D1RectangleGeometry *geometry = NULL;
    D2D1_RECT_F rect = {left, top, right, bottom};
    CHECK(SUCCEEDED(factory->CreateRectangleGeometry(&rect, &geometry)));
    return geometry;
}

static ID2D1Geometry *polygon(const D2D1_POINT_2F *points, unsigned int count, D2D1_FILL_MODE mode)
{
    ID2D1PathGeometry *geometry = NULL;
    ID2D1GeometrySink *sink;
    CHECK(SUCCEEDED(factory->CreatePathGeometry(&geometry)));
    CHECK(SUCCEEDED(geometry->Open(&sink)));
    sink->SetFillMode(mode);
    sink->BeginFigure(points[0], D2D1_FIGURE_BEGIN_FILLED);
    sink->AddLines(points + 1, count - 1);
    sink->EndFigure(D2D1_FIGURE_END_CLOSED);
    CHECK(sink->Close() == S_OK);
    sink->Release();
    return geometry;
}

int main()
{
    static const D2D1_COMBINE_MODE modes[] = {D2D1_COMBINE_MODE_UNION, D2D1_COMBINE_MODE_INTERSECT,
            D2D1_COMBINE_MODE_XOR, D2D1_COMBINE_MODE_EXCLUDE};
    const double pi = 3.14159265358979;
    unsigned int i;

    CHECK(SUCCEEDED(D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &factory)));

    {
        /* partial overlap */
        static const D2D1_POINT_2F probes[] = {{5, 5}, {15, 15}, {25, 25}, {25, 5}};
        static const Expected expected[] = {{700, 1, "1110"}, {100, 1, "0100"}, {600, ~0u, "1010"}, {300, 1, "1000"}};
        ID2D1Geometry *a = rectangle(0, 0, 20, 20), *b = rectangle(10, 10, 30, 30);
        for (i = 0; i < 4; ++i) combine("overlap", a, b, modes[i], NULL, probes, expected[i]);
        a->Release();
        b->Release();
    }
    {
        /* one inside the other, and moved by the transform */
        static const D2D1_POINT_2F probes[] = {{2, 2}, {15, 15}, {28, 28}, {40, 15}};
        static const Expected expected[] = {{900, 1, "1110"}, {100, 1, "0100"}, {800, 2, "1010"}, {800, 2, "1010"}};
        const D2D1_MATRIX_3X2_F transform = {2, 0, 0, 2, 10, 10};
        ID2D1Geometry *a = rectangle(0, 0, 30, 30), *b = rectangle(0, 0, 5, 5);
        for (i = 0; i < 4; ++i) combine("hole", a, b, modes[i], &transform, probes, expected[i]);
        a->Release();
        b->Release();
    }
    {
        /* common edges */
        static const D2D1_POINT_2F probes[] = {{5, 5}, {15, 5}, {15, 15}};
        static const Expected expected[] = {{200, 1, "110"}, {0, 0, "000"}, {200, ~0u, "110"}, {100, 1, "100"}};
        ID2D1Geometry *a = rectangle(0, 0, 10, 10), *b = rectangle(10, 0, 20, 10);
        for (i = 0; i < 4; ++i) combine("adjacent", a, b, modes[i], NULL, probes, expected[i]);
        a->Release();
        b->Release();
    }
    {
        /* the same area */
        static const D2D1_POINT_2F probes[] = {{5, 5}, {15, 5}};
        static const Expected expected[] = {{100, 1, "10"}, {100, 1, "10"}, {0, 0, "00"}, {0, 0, "00"}};
        ID2D1Geometry *a = rectangle(0, 0, 10, 10), *b = rectangle(0, 0, 10, 10);
        for (i = 0; i < 4; ++i) combine("equal", a, b, modes[i], NULL, probes, expected[i]);
        a->Release();
        b->Release();
    }
    {
        /* a tab cut out of a strip */
        static const D2D1_POINT_2F probes[] = {{5, 10}, {60, 10}, {21, 1}, {150, 30}};
        const double tab = 80.0 * 32.0 - (4.0 - pi) * 36.0;
        const Expected expected[] = {{200.0 * 32.0, 1, "1111"}, {tab, 1, "0100"}, {200.0 * 32.0 - tab, ~0u, "1011"},
                {200.0 * 32.0 - tab, ~0u, "1011"}};
        const D2D1_ROUNDED_RECT rounded = {{20, 0, 100, 32}, 6, 6};
        ID2D1RoundedRectangleGeometry *b = NULL;
        ID2D1Geometry *a = rectangle(0, 0, 200, 32);
        CHECK(SUCCEEDED(factory->CreateRoundedRectangleGeometry(&rounded, &b)));
        for (i = 0; i < 4; ++i) combine("tab", a, b, modes[i], NULL, probes, expected[i]);
        for (i = 0; i < 4; ++i) combine("tab without tolerance", a, b, modes[i], NULL, probes, expected[i], 0.0f);
        a->Release();
        b->Release();
    }
    {
        /* curves on both sides, rotated */
        static const D2D1_POINT_2F probes[] = {{50, 50}, {15, 50}, {50, 15}, {90, 90}};
        const D2D1_MATRIX_3X2_F transform = {0, 1, -1, 0, 100, 0};
        const D2D1_ELLIPSE ellipse = {{50, 50}, 40, 20};
        const double area = pi * 800.0, common = 4.0 * 800.0 * atan(0.5);
        const Expected expected[] = {{2 * area - common, 1, "1110"}, {common, 1, "1000"},
                {2 * area - 2 * common, ~0u, "0110"}, {area - common, 2, "0100"}};
        ID2D1EllipseGeometry *a = NULL;
        CHECK(SUCCEEDED(factory->CreateEllipseGeometry(&ellipse, &a)));
        for (i = 0; i < 4; ++i) combine("ellipse", a, a, modes[i], &transform, probes, expected[i]);
        a->Release();
    }
    {
        /* a star overlaps itself, its fill mode decides what the middle is */
        static const D2D1_POINT_2F star[] = {{50, 0}, {79, 90}, {2, 35}, {98, 35}, {21, 90}};
        static const D2D1_POINT_2F probes[] = {{50, 50}, {50, 20}, {90, 80}};
        ID2D1Geometry *b = rectangle(0, 0, 100, 100);
        for (i = 0; i < 2; ++i)
        {
            D2D1_FILL_MODE fill = i ? D2D1_FILL_MODE_WINDING : D2D1_FILL_MODE_ALTERNATE;
            ID2D1Geometry *a = polygon(star, 5, fill);
            Expected inner = {0, ~0u, i ? "110" : "010"}, outer = {0, ~0u, i ? "001" : "101"};
            float area = 0.0f;
            CHECK(a->ComputeArea(NULL, 0.05f, &area) == S_OK);
            inner.area = area;
            outer.area = 10000.0 - area;
            combine("star", a, b, D2D1_COMBINE_MODE_INTERSECT, NULL, probes, inner);
            combine("star", b, a, D2D1_COMBINE_MODE_EXCLUDE, NULL, probes, outer);
            a->Release();
        }
        b->Release();
    }
    factory->Release();
    printf("Direct2D geometry combination: %d failures\n", failures);
    return failures ? 1 : 0;
}
