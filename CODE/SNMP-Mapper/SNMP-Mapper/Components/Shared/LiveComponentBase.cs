using Microsoft.AspNetCore.Components;
using SNMP_Mapper.Services;

namespace SNMP_Mapper.Components.Shared;

/// <summary>Base component that re-renders whenever the network store reports changes (e.g. after each poll cycle).</summary>
public abstract class LiveComponentBase : ComponentBase, IDisposable
{
    [Inject] protected NetworkStore Store { get; set; } = default!;

    protected override void OnInitialized()
    {
        Store.Changed += OnStoreChanged;
    }

    private void OnStoreChanged() => _ = InvokeAsync(() =>
    {
        OnDataChanged();
        StateHasChanged();
    });

    protected virtual void OnDataChanged() { }

    public virtual void Dispose()
    {
        Store.Changed -= OnStoreChanged;
        GC.SuppressFinalize(this);
    }
}
