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

    (void)&run; (void)linear; (void)bezier; (void)position;
    auto first = compositor.CreateContainerVisual();
    auto second = compositor.CreateContainerVisual();
    auto child = compositor.CreateSpriteVisual();
    auto other = compositor.CreateSpriteVisual();
    auto show = [&]( const char *name )
    {
        auto parent = child.Parent();
        printf( "case %s\n  0 parent=%s first=%d second=%d\n", name, !parent ? "none" : parent == first ? "first" :
                parent == second ? "second" : "other", first.Children().Count(), second.Children().Count() );
        fflush( stdout );
    };
    auto attempt = [&]( const char *name, std::function<void()> action )
    {
        try { action(); } catch (hresult_error const &error) { printf( "  error %08x in %s\n", (unsigned int)error.code(), name ); }
        show( name );
    };
    show( "new" );
    attempt( "insert", [&] { first.Children().InsertAtTop( child ); } );
    attempt( "insert again top", [&] { first.Children().InsertAtTop( child ); } );
    attempt( "insert again bottom", [&] { first.Children().InsertAtBottom( child ); } );
    attempt( "insert elsewhere", [&] { second.Children().InsertAtTop( child ); } );
    attempt( "remove from first", [&] { first.Children().Remove( child ); } );
    attempt( "insert free", [&] { second.Children().InsertAtTop( child ); } );
    attempt( "insert above itself", [&] { second.Children().InsertAbove( child, child ); } );
    attempt( "remove from wrong", [&] { first.Children().Remove( child ); } );
    attempt( "remove all", [&] { second.Children().RemoveAll(); } );
    attempt( "insert above missing", [&] { second.Children().InsertAbove( child, other ); } );
    attempt( "insert null", [&] { second.Children().InsertAtTop( nullptr ); } );
    attempt( "insert into itself", [&] { first.Children().InsertAtTop( first ); } );
    attempt( "cycle", [&] { second.Children().InsertAtTop( first ); first.Children().InsertAtTop( second ); } );
    attempt( "parent released", [&] { auto temporary = compositor.CreateContainerVisual(); temporary.Children().InsertAtTop( child ); } );
    attempt( "insert after release", [&] { first.Children().InsertAtTop( child ); } );
    {
        auto temporary = compositor.CreateContainerVisual();
        auto children = temporary.Children();
        child = compositor.CreateSpriteVisual();
        children.InsertAtTop( child );
        temporary = nullptr;
        auto parent = child.Parent();
        printf( "case collection kept\n  0 parent=%d count=%d\n", !!parent, children.Count() );
    }
    return 0;
}
