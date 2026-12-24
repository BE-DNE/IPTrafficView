using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using IPTrafficView.ViewModels;

namespace IPTrafficView.Views;

public partial class PacketInspectorView : UserControl
{
    private PacketInspectorViewModel? _vm;

    public PacketInspectorView()
    {
        InitializeComponent();
        DataContextChanged += OnDataContextChanged;
        Diagram.CellClicked += (offset, length) => _vm?.SelectBytes(offset, length);
    }

    private void OnDataContextChanged(object sender, DependencyPropertyChangedEventArgs e)
    {
        if (_vm != null) _vm.PropertyChanged -= OnVmPropertyChanged;
        _vm = DataContext as PacketInspectorViewModel;
        if (_vm != null) _vm.PropertyChanged += OnVmPropertyChanged;
    }

    private void OnVmPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(PacketInspectorViewModel.FirstHighlightedLine) && _vm?.FirstHighlightedLine is { } line)
            HexList.ScrollIntoView(line);
    }

    private void FieldTree_SelectedItemChanged(object sender, RoutedPropertyChangedEventArgs<object> e)
    {
        if (_vm != null) _vm.SelectedField = e.NewValue as FieldNode;
    }
}
