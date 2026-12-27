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

static int now()
{
    LARGE_INTEGER counter;
    QueryPerformanceCounter( &counter );
    return (int)((counter.QuadPart - start.QuadPart) * 1000 / frequency.QuadPart);
}

struct owner : implements<owner, IInteractionTrackerOwner>
{
    char name;
    owner( char label ) : name( label ) {}
    void CustomAnimationStateEntered( InteractionTracker const &, InteractionTrackerCustomAnimationStateEnteredArgs const &args )
    { printf( "  %4d %c custom id=%d\n", now(), name, args.RequestId() ); }
    void IdleStateEntered( InteractionTracker const &tracker, InteractionTrackerIdleStateEnteredArgs const &args )
    { printf( "  %4d %c idle id=%d x=%.2f y=%.2f scale=%.3f\n", now(), name, args.RequestId(), tracker.Position().x, tracker.Position().y, tracker.Scale() ); }
    void InertiaStateEntered( InteractionTracker const &, InteractionTrackerInertiaStateEnteredArgs const &args )
    { printf( "  %4d %c inertia id=%d\n", now(), name, args.RequestId() ); }
    void InteractingStateEntered( InteractionTracker const &, InteractionTrackerInteractingStateEnteredArgs const &args )
    { printf( "  %4d %c interacting id=%d\n", now(), name, args.RequestId() ); }
    void RequestIgnored( InteractionTracker const &, InteractionTrackerRequestIgnoredArgs const &args )
    { printf( "  %4d %c ignored id=%d\n", now(), name, args.RequestId() ); }
    void ValuesChanged( InteractionTracker const &, InteractionTrackerValuesChangedArgs const &args )
    {
        printf( "  %4d %c values id=%d x=%.2f y=%.2f scale=%.3f\n", now(), name, args.RequestId(),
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

int main()
{
    init_apartment( apartment_type::single_threaded );
    QueryPerformanceFrequency( &frequency );
    com_ptr<ABI::Windows::System::IDispatcherQueueController> queue;
    DispatcherQueueOptions options = {sizeof(options), DQTYPE_THREAD_CURRENT, DQTAT_COM_NONE};
    check_hresult( CreateDispatcherQueueController( options, queue.put() ) );
    Compositor compositor;
    auto create = [&]( char name )
    {
        auto tracker = InteractionTracker::CreateWithOwner( compositor, make<owner>( name ) );
        tracker.MaxPosition( {1000.0f, 1000.0f, 0.0f} );
        tracker.MaxScale( 4.0f );
        return tracker;
    };
    auto a = create( 'A' ), b = create( 'B' ), c = create( 'C' ), d = create( 'D' );
    auto run = [&]( const char *name, std::function<void()> const &requests )
    {
        printf( "case %s\n", name );
        QueryPerformanceCounter( &start );
        requests();
        pump( 400 );
        fflush( stdout );
    };
    auto to = [&]( char name, InteractionTracker const &tracker, float x, float y )
    { int id = tracker.TryUpdatePosition( {x, y, 0.0f} ); printf( "  %4d %c request id=%d x=%.0f y=%.0f\n", now(), name, id, x, y ); };
    auto by = [&]( char name, InteractionTracker const &tracker, float x, float y )
    { int id = tracker.TryUpdatePositionBy( {x, y, 0.0f} ); printf( "  %4d %c request id=%d by x=%.0f y=%.0f\n", now(), name, id, x, y ); };
    auto scale = [&]( char name, InteractionTracker const &tracker, float value )
    { int id = tracker.TryUpdateScale( value, {} ); printf( "  %4d %c request id=%d scale=%.0f\n", now(), name, id, value ); };

    run( "start at zero", [&] { to( 'A', a, 0, 0 ); } );
    run( "new position", [&] { to( 'A', a, 100, 200 ); } );
    run( "same position", [&] { to( 'A', a, 100, 200 ); } );
    run( "same position again", [&] { to( 'A', a, 100, 200 ); } );
    run( "by nothing", [&] { by( 'A', a, 0, 0 ); } );
    run( "beyond the end", [&] { to( 'A', a, 5000, 200 ); } );
    run( "beyond the end again", [&] { to( 'A', a, 6000, 200 ); } );
    run( "by beyond the end", [&] { by( 'A', a, 50, 0 ); } );
    run( "new scale", [&] { scale( 'A', a, 2 ); } );
    run( "same scale", [&] { scale( 'A', a, 2 ); } );
    run( "position twice at once", [&] { to( 'A', a, 300, 200 ); to( 'A', a, 300, 200 ); } );
    run( "there and back at once", [&] { to( 'A', a, 500, 200 ); to( 'A', a, 300, 200 ); } );
    run( "two positions at once", [&] { to( 'A', a, 400, 200 ); to( 'A', a, 450, 200 ); } );

    InteractionTracker::SetBindingMode( c, d, InteractionBindingAxisModes::PositionY );
    pump( 100 );
    run( "tied, only the first", [&] { to( 'C', c, 0, 100 ); } );
    run( "tied, both at once", [&] { to( 'C', c, 0, 400 ); to( 'D', d, 0, 400 ); } );
    run( "tied, both at once with new x", [&] { to( 'C', c, 50, 500 ); to( 'D', d, 0, 500 ); } );
    run( "tied, second later", [&] { to( 'C', c, 50, 600 ); pump( 200 ); to( 'D', d, 0, 600 ); } );
    run( "tied, both to the same place", [&] { to( 'C', c, 50, 600 ); to( 'D', d, 0, 600 ); } );
    run( "free, both at once", [&] { to( 'A', a, 10, 10 ); to( 'B', b, 10, 10 ); } );
    return 0;
}
