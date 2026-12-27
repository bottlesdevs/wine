#include <windows.h>
#include <stdio.h>
#include <functional>
#include <dispatcherqueue.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Foundation.Numerics.h>
#include <winrt/Windows.System.h>
#include <winrt/Windows.UI.h>
#include <winrt/Windows.UI.Composition.h>
#include <winrt/Windows.UI.Composition.Interactions.h>
#pragma comment(lib, "windowsapp")

using namespace winrt;
using namespace winrt::Windows::Foundation::Numerics;
using namespace winrt::Windows::UI::Composition;
using namespace winrt::Windows::UI::Composition::Interactions;

static LARGE_INTEGER frequency, start;
static int values;

static int now()
{
    LARGE_INTEGER counter;
    QueryPerformanceCounter( &counter );
    return (int)((counter.QuadPart - start.QuadPart) * 1000 / frequency.QuadPart);
}

struct owner : implements<owner, IInteractionTrackerOwner>
{
    void CustomAnimationStateEntered( InteractionTracker const &, InteractionTrackerCustomAnimationStateEnteredArgs const &args )
    { printf( "  %4d custom id=%d\n", now(), args.RequestId() ); }
    void IdleStateEntered( InteractionTracker const &tracker, InteractionTrackerIdleStateEnteredArgs const &args )
    { printf( "  %4d idle id=%d x=%.2f y=%.2f scale=%.3f\n", now(), args.RequestId(), tracker.Position().x, tracker.Position().y, tracker.Scale() ); }
    void InertiaStateEntered( InteractionTracker const &, InteractionTrackerInertiaStateEnteredArgs const &args )
    { printf( "  %4d inertia id=%d\n", now(), args.RequestId() ); }
    void InteractingStateEntered( InteractionTracker const &, InteractionTrackerInteractingStateEnteredArgs const &args )
    { printf( "  %4d interacting id=%d\n", now(), args.RequestId() ); }
    void RequestIgnored( InteractionTracker const &, InteractionTrackerRequestIgnoredArgs const &args )
    { printf( "  %4d ignored id=%d\n", now(), args.RequestId() ); }
    void ValuesChanged( InteractionTracker const &, InteractionTrackerValuesChangedArgs const &args )
    {
        if (++values <= 60) printf( "  %4d values id=%d x=%.2f y=%.2f scale=%.3f\n", now(), args.RequestId(),
                args.Position().x, args.Position().y, args.Scale() );
    }
};

static void pump( DWORD time )
{
    DWORD end = GetTickCount() + time;
    MSG msg;
    while (GetTickCount() < end)
    {
        while (PeekMessageW( &msg, nullptr, 0, 0, PM_REMOVE )) DispatchMessageW( &msg );
        Sleep( 1 );
    }
}

static void run( InteractionTracker const &tracker, const char *name, std::function<int()> first,
        DWORD wait = 0, std::function<int()> second = nullptr )
{
    tracker.TryUpdateScale( 1.0f, {} );
    tracker.TryUpdatePosition( {10.0f, 0.0f, 0.0f} );
    pump( 150 );
    printf( "case %s\n", name );
    values = 0;
    QueryPerformanceCounter( &start );
    try
    {
        int id = first();
        printf( "  %4d request id=%d\n", now(), id );
        if (second)
        {
            pump( wait );
            id = second();
            printf( "  %4d second request id=%d\n", now(), id );
        }
    }
    catch (hresult_error const &error) { printf( "  error %08x\n", (unsigned int)error.code() ); }
    pump( 700 );
    fflush( stdout );
}

int main()
{
    init_apartment( apartment_type::single_threaded );
    QueryPerformanceFrequency( &frequency );
    com_ptr<ABI::Windows::System::IDispatcherQueueController> queue;
    DispatcherQueueOptions options = {sizeof(options), DQTYPE_THREAD_CURRENT, DQTAT_COM_NONE};
    check_hresult( CreateDispatcherQueueController( options, queue.put() ) );
    Compositor compositor;
    auto tracker = InteractionTracker::CreateWithOwner( compositor, make<owner>() );
    tracker.MaxPosition( {500.0f, 500.0f, 0.0f} );
    tracker.MinScale( 0.5f );
    tracker.MaxScale( 4.0f );
    auto linear = compositor.CreateLinearEasingFunction();
    auto bezier = compositor.CreateCubicBezierEasingFunction( {0.0f, 0.0f}, {0.0f, 1.0f} );
    auto make_animation = [&]( float x, CompositionEasingFunction const &easing, int duration )
    {
        auto animation = compositor.CreateVector3KeyFrameAnimation();
        if (easing) animation.InsertKeyFrame( 1.0f, {x, x, 0.0f}, easing );
        else animation.InsertKeyFrame( 1.0f, {x, x, 0.0f} );
        animation.Duration( std::chrono::milliseconds( duration ) );
        return animation;
    };
    auto position = [&]( CompositionAnimation const &animation ) { return tracker.TryUpdatePositionWithAnimation( animation ); };

    printf( "case defaults\n  0 duration=%lld count=%d behavior=%d\n", (long long)compositor.CreateVector3KeyFrameAnimation().Duration().count(),
            compositor.CreateVector3KeyFrameAnimation().IterationCount(), (int)compositor.CreateVector3KeyFrameAnimation().IterationBehavior() );
    auto steps = [&]( int count, int first, int last, bool single_first, bool single_last )
    {
        auto easing = compositor.CreateStepEasingFunction( count );
        printf( "  0 initial=%d final=%d count=%d\n", easing.InitialStep(), easing.FinalStep(), easing.StepCount() );
        if (first >= 0) easing.InitialStep( first );
        if (last >= 0) easing.FinalStep( last );
        easing.IsInitialStepSingleFrame( single_first );
        easing.IsFinalStepSingleFrame( single_last );
        return position( make_animation( 210.0f, easing, 600 ) );
    };
    run( tracker, "step 1", [&] { return steps( 1, -1, -1, false, false ); } );
    run( tracker, "step 4", [&] { return steps( 4, -1, -1, false, false ); } );
    run( tracker, "step 4 single first", [&] { return steps( 4, -1, -1, true, false ); } );
    run( tracker, "step 4 single last", [&] { return steps( 4, -1, -1, false, true ); } );
    run( tracker, "step 4 single both", [&] { return steps( 4, -1, -1, true, true ); } );
    run( tracker, "step 4 from 1 to 3", [&] { return steps( 4, 1, 3, false, false ); } );
    run( tracker, "same place", [&] { auto a = compositor.CreateVector3KeyFrameAnimation(); a.InsertKeyFrame( 1.0f, {10.0f, 0.0f, 0.0f}, linear );
            a.Duration( std::chrono::milliseconds( 100 ) ); return position( a ); } );
    run( tracker, "zero key", [&] { auto a = make_animation( 210.0f, linear, 200 ); a.InsertKeyFrame( 0.0f, {100.0f, 0.0f, 0.0f}, linear ); return position( a ); } );
    run( tracker, "replaced key", [&] { auto a = make_animation( 210.0f, linear, 200 ); a.InsertKeyFrame( 1.0f, {50.0f, 0.0f, 0.0f}, linear ); return position( a ); } );
    run( tracker, "changed later", [&] { auto a = make_animation( 210.0f, linear, 200 ); int id = position( a ); a.InsertKeyFrame( 1.0f, {50.0f, 0.0f, 0.0f}, linear ); return id; } );
    run( tracker, "reverse", [&] { auto a = make_animation( 210.0f, linear, 200 ); a.Direction( AnimationDirection::Reverse ); return position( a ); } );
    run( tracker, "scale beyond", [&] { auto a = compositor.CreateScalarKeyFrameAnimation(); a.InsertKeyFrame( 1.0f, 6.0f, linear );
            a.Duration( std::chrono::milliseconds( 150 ) ); return tracker.TryUpdateScaleWithAnimation( a, {0.0f, 0.0f, 0.0f} ); } );
    return 0;
}
