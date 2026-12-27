/* Does an interaction tracker answer a request that doesn't move it?
 * "candidate" fails if a request stays unanswered, without it the program only reports, for use on Windows. */
#define COBJMACROS
#define INITGUID
#include <stdio.h>
#include "windows.h"
#include "winstring.h"
#include "roapi.h"
#include "objbase.h"
#define WIDL_using_Windows_Foundation
#define WIDL_using_Windows_Foundation_Collections
#include "windows.foundation.h"
#define WIDL_using_Windows_Foundation_Numerics
#include "windows.foundation.numerics.h"
#define WIDL_using_Windows_UI
#include "windows.ui.h"
#define WIDL_using_Windows_UI_Composition
#include "windows.ui.composition.h"
#define WIDL_using_Windows_UI_Composition_Core
#include "windows.ui.composition.core.h"
#define WIDL_using_Windows_UI_Composition_Desktop
#include "windows.ui.composition.interop.h"
#define WIDL_using_Windows_UI_Composition_Interactions
#include "windows.ui.composition.interactions.h"

static void check(const char *name,HRESULT hr)
{
    if(FAILED(hr)){printf("FAIL %s %08lx\n",name,(unsigned long)hr);fflush(stdout);ExitProcess(2);}
}
static HSTRING string(const WCHAR *text)
{
    HSTRING value;check("string",WindowsCreateString(text,lstrlenW(text),&value));return value;
}

/* one answer for each request id */
struct owner
{
    IInteractionTrackerOwner iface;
    LONG refs,answers[64];
    struct Vector3 answered[64];
};

static ULONG WINAPI owner_addref(IInteractionTrackerOwner *iface){return InterlockedIncrement(&((struct owner *)iface)->refs);}
static ULONG WINAPI owner_release(IInteractionTrackerOwner *iface){return InterlockedDecrement(&((struct owner *)iface)->refs);}
static HRESULT WINAPI owner_query(IInteractionTrackerOwner *iface,REFIID iid,void **out)
{
    if(!out)return E_POINTER;
    *out=NULL;
    if(!IsEqualGUID(iid,&IID_IUnknown)&&!IsEqualGUID(iid,&IID_IInspectable)&&!IsEqualGUID(iid,&IID_IAgileObject)&&
       !IsEqualGUID(iid,&IID_IInteractionTrackerOwner))return E_NOINTERFACE;
    *out=iface;owner_addref(iface);return S_OK;
}
static HRESULT WINAPI owner_iids(IInteractionTrackerOwner *iface,ULONG *count,IID **iids)
{ if(!count||!iids)return E_POINTER;*count=0;*iids=NULL;return S_OK; }
static HRESULT WINAPI owner_name(IInteractionTrackerOwner *iface,HSTRING *value)
{ if(!value)return E_POINTER;*value=NULL;return S_OK; }
static HRESULT WINAPI owner_trust(IInteractionTrackerOwner *iface,TrustLevel *value)
{ if(!value)return E_POINTER;*value=BaseTrust;return S_OK; }

#define OWNER_STATE(name) \
static HRESULT WINAPI owner_##name(IInteractionTrackerOwner *iface,IInteractionTracker *sender, \
        IInteractionTracker##name##Args *args) { return S_OK; }
OWNER_STATE(CustomAnimationStateEntered)
OWNER_STATE(IdleStateEntered)
OWNER_STATE(InertiaStateEntered)
OWNER_STATE(InteractingStateEntered)
OWNER_STATE(RequestIgnored)

static HRESULT WINAPI owner_values(IInteractionTrackerOwner *iface,IInteractionTracker *sender,
        IInteractionTrackerValuesChangedArgs *args)
{
    struct owner *owner=(struct owner *)iface;
    struct Vector3 position;
    INT32 request;
    check("event position",IInteractionTrackerValuesChangedArgs_get_Position(args,&position));
    check("event request",IInteractionTrackerValuesChangedArgs_get_RequestId(args,&request));
    if(request<0||request>=64)return S_OK;
    owner->answered[request]=position;InterlockedIncrement(&owner->answers[request]);
    return S_OK;
}
static const IInteractionTrackerOwnerVtbl owner_vtbl=
{
    owner_query,owner_addref,owner_release,owner_iids,owner_name,owner_trust,
    owner_CustomAnimationStateEntered,owner_IdleStateEntered,owner_InertiaStateEntered,
    owner_InteractingStateEntered,owner_RequestIgnored,owner_values
};

static int unanswered;
static void report(const char *label,struct owner *owner,INT32 request)
{
    MSG message;
    int i;
    for(i=0;i<50&&!owner->answers[request];++i)
    {
        while(PeekMessageW(&message,NULL,0,0,PM_REMOVE))DispatchMessageW(&message);
        Sleep(20);
    }
    printf("%s REQUEST=%d ANSWERS=%ld XYZ=%g,%g,%g\n",label,request,owner->answers[request],
            owner->answered[request].X,owner->answered[request].Y,owner->answered[request].Z);
    unanswered+=!owner->answers[request];
}

int main(int argc,char **argv)
{
    static struct owner owner={.iface={&owner_vtbl},.refs=1},tied_owner={.iface={&owner_vtbl},.refs=1};
    IInspectable *instance;
    ICompositorController *controller;
    ICompositor *compositor;
    IInteractionTrackerStatics *factory;
    IInteractionTrackerStatics2 *factory2;
    IInteractionTracker *tracker,*tied;
    HSTRING name;
    INT32 request,tied_request;

    setvbuf(stdout,NULL,_IONBF,0);
    check("initialize",RoInitialize(RO_INIT_MULTITHREADED));
    name=string(RuntimeClass_Windows_UI_Composition_Core_CompositorController);
    check("activate",RoActivateInstance(name,&instance));WindowsDeleteString(name);
    check("controller",IInspectable_QueryInterface(instance,&IID_ICompositorController,(void **)&controller));IInspectable_Release(instance);
    check("compositor",ICompositorController_get_Compositor(controller,&compositor));
    name=string(RuntimeClass_Windows_UI_Composition_Interactions_InteractionTracker);
    check("factory",RoGetActivationFactory(name,&IID_IInteractionTrackerStatics,(void **)&factory));WindowsDeleteString(name);
    check("tracker",IInteractionTrackerStatics_CreateWithOwner(factory,compositor,&owner.iface,&tracker));
    check("max",IInteractionTracker_put_MaxPosition(tracker,((struct Vector3){1000,1000,0})));
    check("max scale",IInteractionTracker_put_MaxScale(tracker,4.0f));
    check("commit",ICompositorController_Commit(controller));

#define REQUEST(label,call) check(label,call);check("commit",ICompositorController_Commit(controller));report(label,&owner,request)
    REQUEST("NEW_POSITION",IInteractionTracker_TryUpdatePosition(tracker,((struct Vector3){100,200,0}),&request));
    REQUEST("SAME_POSITION",IInteractionTracker_TryUpdatePosition(tracker,((struct Vector3){100,200,0}),&request));
    REQUEST("BY_NOTHING",IInteractionTracker_TryUpdatePositionBy(tracker,((struct Vector3){0,0,0}),&request));
    REQUEST("BEYOND_THE_END",IInteractionTracker_TryUpdatePosition(tracker,((struct Vector3){5000,200,0}),&request));
    REQUEST("BEYOND_AGAIN",IInteractionTracker_TryUpdatePosition(tracker,((struct Vector3){6000,200,0}),&request));
    REQUEST("NEW_SCALE",IInteractionTracker_TryUpdateScale(tracker,2.0f,((struct Vector3){0}),&request));
    REQUEST("SAME_SCALE",IInteractionTracker_TryUpdateScale(tracker,2.0f,((struct Vector3){0}),&request));

    /* Excel ties the panes of a sheet together and sends each of them a request in one go. */
    check("statics 2",IInteractionTrackerStatics_QueryInterface(factory,&IID_IInteractionTrackerStatics2,(void **)&factory2));
    check("tied tracker",IInteractionTrackerStatics_CreateWithOwner(factory,compositor,&tied_owner.iface,&tied));
    check("tied max",IInteractionTracker_put_MaxPosition(tied,((struct Vector3){1000,1000,0})));
    check("tie",IInteractionTrackerStatics2_SetBindingMode(factory2,tracker,tied,InteractionBindingAxisModes_PositionY));
    check("commit",ICompositorController_Commit(controller));
    check("TIED_FIRST",IInteractionTracker_TryUpdatePosition(tracker,((struct Vector3){300,400,0}),&request));
    check("TIED_SECOND",IInteractionTracker_TryUpdatePosition(tied,((struct Vector3){0,400,0}),&tied_request));
    check("commit",ICompositorController_Commit(controller));
    report("TIED_FIRST",&owner,request);
    report("TIED_SECOND",&tied_owner,tied_request);

    IInteractionTracker_Release(tied);IInteractionTrackerStatics2_Release(factory2);
    IInteractionTracker_Release(tracker);IInteractionTrackerStatics_Release(factory);
    ICompositor_Release(compositor);ICompositorController_Release(controller);RoUninitialize();
    printf("UNANSWERED_REQUESTS=%d\n",unanswered);
    return argc>1&&!strcmp(argv[1],"candidate")&&unanswered?10:0;
}
