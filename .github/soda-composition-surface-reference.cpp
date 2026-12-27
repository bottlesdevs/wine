#include <windows.h>
#include <stdio.h>
#include <dispatcherqueue.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Foundation.Numerics.h>
#include <winrt/Windows.System.h>
#include <winrt/Windows.UI.h>
#include <winrt/Windows.UI.Composition.h>
#include <winrt/Windows.UI.Composition.Core.h>
#pragma comment(lib, "windowsapp")

using namespace winrt;
using namespace winrt::Windows::UI::Composition;

static int raised, nested;
static DWORD raised_thread;

static void pump( DWORD time )
{
    DWORD end = GetTickCount() + time;
    MSG msg;
    while (GetTickCount() < end)
    {
        while (PeekMessageW( &msg, nullptr, 0, 0, PM_REMOVE )) DispatchMessageW( &msg );
        Sleep( 5 );
    }
}

template<typename F> static void check( Core::CompositorController const &controller, const char *name, F change )
{
    controller.Commit();
    pump( 60 );
    raised = 0;
    change();
    int direct = raised;
    change();
    int twice = raised;
    pump( 150 );
    printf( "%s first=%d second=%d later=%d same_thread=%d\n", name, direct, twice - direct, raised - twice,
            !raised || raised_thread == GetCurrentThreadId() );
    fflush( stdout );
}

int main()
{
    init_apartment( apartment_type::single_threaded );
    com_ptr<ABI::Windows::System::IDispatcherQueueController> queue;
    DispatcherQueueOptions options = {sizeof(options), DQTYPE_THREAD_CURRENT, DQTAT_COM_NONE};
    check_hresult( CreateDispatcherQueueController( options, queue.put() ) );
    Core::CompositorController controller;
    Compositor compositor = controller.Compositor();
    controller.CommitNeeded( [&]( auto &&, auto && ) { ++raised; raised_thread = GetCurrentThreadId(); } );
    auto root = compositor.CreateContainerVisual();
    auto visual = compositor.CreateSpriteVisual();
    auto child = compositor.CreateSpriteVisual();
    auto clip = compositor.CreateInsetClip();
    float value = 0.0f;

    check( controller, "nothing", [&] {} );
    check( controller, "create visual", [&] { compositor.CreateSpriteVisual(); } );
    check( controller, "opacity", [&] { visual.Opacity( value += 0.01f ); } );
    check( controller, "same opacity", [&] { visual.Opacity( value ); } );
    check( controller, "offset", [&] { visual.Offset( {value += 1.0f, 0.0f, 0.0f} ); } );
    check( controller, "brush", [&] { visual.Brush( compositor.CreateColorBrush( {255, 1, 2, 3} ) ); } );
    check( controller, "insert child", [&] { root.Children().RemoveAll(); root.Children().InsertAtTop( child ); } );
    root.Children().InsertAtTop( visual );
    check( controller, "clip", [&] { clip.LeftInset( value += 1.0f ); } );
    visual.Clip( clip );
    check( controller, "create animation", [&] { compositor.CreateScalarKeyFrameAnimation(); } );
    auto scalar = compositor.CreateScalarKeyFrameAnimation();
    scalar.InsertKeyFrame( 1.0f, 0.5f );
    scalar.Duration( std::chrono::milliseconds( 20 ) );
    check( controller, "start scalar", [&] { visual.StartAnimation( L"Opacity", scalar ); } );
    check( controller, "stop scalar", [&] { visual.StopAnimation( L"Opacity" ); } );
    auto boolean = compositor.CreateBooleanKeyFrameAnimation();
    boolean.InsertKeyFrame( 0.9f, false );
    boolean.Duration( std::chrono::milliseconds( 20 ) );
    check( controller, "start boolean", [&] { visual.StartAnimation( L"IsVisible", boolean ); } );
    auto expression = compositor.CreateExpressionAnimation( L"0.25" );
    check( controller, "start expression", [&] { visual.StartAnimation( L"Opacity", expression ); } );
    check( controller, "start clip", [&] { clip.StartAnimation( L"LeftInset", scalar ); } );
    check( controller, "batch", [&] { auto batch = compositor.CreateScopedBatch( CompositionBatchTypes::Animation );
           visual.StartAnimation( L"Opacity", scalar ); batch.End(); } );

    auto one_frame = compositor.CreateBooleanKeyFrameAnimation();
    one_frame.InsertKeyFrame( 0.5f, false );
    one_frame.Duration( std::chrono::milliseconds( 1 ) );
    visual.StopAnimation( L"IsVisible" );
    visual.IsVisible( true );
    visual.StartAnimation( L"IsVisible", one_frame );
    controller.Commit();
    pump( 300 );
    printf( "visible after an ended animation %d\n", visual.IsVisible() );
    return 0;
}
