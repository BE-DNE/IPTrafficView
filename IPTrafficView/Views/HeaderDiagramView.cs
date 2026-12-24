using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using IPTrafficView.Decoding;

namespace IPTrafficView.Views;

/// <summary>
/// Draws protocol headers as the classic RFC bit diagram: 32 bits per row, every field a box spanning its bits,
/// with the decoded value inside. Clicking a box selects its bytes in the hex view.
/// </summary>
public sealed class HeaderDiagramView : ContentControl
{
    public static readonly DependencyProperty DiagramsProperty = DependencyProperty.Register(
        nameof(Diagrams), typeof(IEnumerable<HeaderDiagram>), typeof(HeaderDiagramView),
        new PropertyMetadata(null, (d, _) => ((HeaderDiagramView)d).Rebuild()));

    public static readonly DependencyProperty HighlightOffsetProperty = DependencyProperty.Register(
        nameof(HighlightOffset), typeof(int), typeof(HeaderDiagramView),
        new PropertyMetadata(-1, (d, _) => ((HeaderDiagramView)d).UpdateHighlight()));

    public static readonly DependencyProperty HighlightLengthProperty = DependencyProperty.Register(
        nameof(HighlightLength), typeof(int), typeof(HeaderDiagramView),
        new PropertyMetadata(0, (d, _) => ((HeaderDiagramView)d).UpdateHighlight()));

    private static readonly Brush[] Palette =
    [
        Freeze(new SolidColorBrush(Color.FromRgb(0xEA, 0xF2, 0xFB))),
        Freeze(new SolidColorBrush(Color.FromRgb(0xEE, 0xF7, 0xEC))),
        Freeze(new SolidColorBrush(Color.FromRgb(0xFB, 0xF3, 0xE6))),
        Freeze(new SolidColorBrush(Color.FromRgb(0xF3, 0xEE, 0xF9))),
    ];
    private static readonly Brush HighlightBrush = Freeze(new SolidColorBrush(Color.FromRgb(0xFF, 0xE0, 0x8A)));
    private static readonly Brush LineBrush = Freeze(new SolidColorBrush(Color.FromRgb(0x8A, 0x96, 0xA8)));

    private readonly List<(Border Box, Brush Normal, int Start, int End)> _boxes = [];

    public IEnumerable<HeaderDiagram>? Diagrams
    {
        get => (IEnumerable<HeaderDiagram>?)GetValue(DiagramsProperty);
        set => SetValue(DiagramsProperty, value);
    }

    public int HighlightOffset { get => (int)GetValue(HighlightOffsetProperty); set => SetValue(HighlightOffsetProperty, value); }
    public int HighlightLength { get => (int)GetValue(HighlightLengthProperty); set => SetValue(HighlightLengthProperty, value); }

    /// <summary>Raised with (byte offset, byte length) of the clicked field.</summary>
    public event Action<int, int>? CellClicked;

    private static Brush Freeze(Brush b)
    {
        b.Freeze();
        return b;
    }

    private void Rebuild()
    {
        _boxes.Clear();
        var panel = new StackPanel { Margin = new Thickness(8) };
        var diagrams = Diagrams?.ToList() ?? [];
        if (diagrams.Count == 0)
        {
            panel.Children.Add(new TextBlock { Text = "Select a packet to see its headers as RFC bit diagrams.", Foreground = Brushes.Gray });
        }
        foreach (var diagram in diagrams)
        {
            panel.Children.Add(new TextBlock
            {
                Text = diagram.Title,
                FontWeight = FontWeights.SemiBold,
                Margin = new Thickness(0, 6, 0, 2)
            });
            panel.Children.Add(BuildGrid(diagram));
        }
        Content = new ScrollViewer
        {
            Content = panel,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto
        };
        UpdateHighlight();
    }

    private Grid BuildGrid(HeaderDiagram diagram)
    {
        var segments = DiagramText.Layout(diagram);
        int rows = segments.Count == 0 ? 0 : segments.Max(s => s.Row + s.RowSpan);

        var grid = new Grid { MinWidth = 640, MaxWidth = 1100, HorizontalAlignment = HorizontalAlignment.Left };
        for (int c = 0; c < 32; c++) grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // bit ruler
        for (int r = 0; r < rows; r++) grid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Auto), MinHeight = 34 });

        // Bit ruler: 0..31 with byte boundaries emphasised.
        for (int c = 0; c < 32; c++)
        {
            var t = new TextBlock
            {
                Text = c.ToString(),
                FontSize = 9.5,
                HorizontalAlignment = HorizontalAlignment.Center,
                Foreground = c % 8 == 0 ? Brushes.Black : Brushes.Gray,
                FontWeight = c % 8 == 0 ? FontWeights.Bold : FontWeights.Normal
            };
            Grid.SetColumn(t, c);
            grid.Children.Add(t);
        }

        var cellIndex = new Dictionary<DiagramCell, int>();
        foreach (var s in segments)
        {
            if (!cellIndex.TryGetValue(s.Cell, out int index)) cellIndex[s.Cell] = index = cellIndex.Count;
            var normal = Palette[index % Palette.Length];
            bool narrow = s.Width <= 2;
            var text = new TextBlock
            {
                TextAlignment = TextAlignment.Center,
                TextTrimming = TextTrimming.CharacterEllipsis,
                VerticalAlignment = VerticalAlignment.Center,
                FontSize = narrow ? 10 : 11,
                Margin = new Thickness(2, 1, 2, 1)
            };
            if (!narrow) text.Inlines.Add(new System.Windows.Documents.Run((s.First ? s.Cell.Label : s.Cell.Label + " (cont.)") + "\n") { Foreground = Brushes.DimGray, FontSize = 10 });
            else text.Inlines.Add(new System.Windows.Documents.Run(s.Cell.Label + "\n") { Foreground = Brushes.DimGray, FontSize = 9 });
            text.Inlines.Add(new System.Windows.Documents.Run(s.Cell.Value) { FontFamily = new FontFamily("Consolas"), FontWeight = FontWeights.SemiBold });

            var box = new Border
            {
                Background = normal,
                BorderBrush = LineBrush,
                BorderThickness = new Thickness(0.5),
                Child = text,
                Cursor = Cursors.Hand,
                ToolTip = $"{s.Cell.Label}: {s.Cell.Value}\n{s.Cell.BitLength} bit(s) at bit offset {s.Cell.BitOffset}"
            };
            Grid.SetRow(box, s.Row + 1);
            Grid.SetColumn(box, s.Column);
            Grid.SetColumnSpan(box, s.Width);
            Grid.SetRowSpan(box, s.RowSpan);
            grid.Children.Add(box);

            int start = diagram.ByteOffset + s.Cell.BitOffset / 8;
            int end = diagram.ByteOffset + (s.Cell.BitOffset + s.Cell.BitLength + 7) / 8;
            _boxes.Add((box, normal, start, end));
            box.MouseLeftButtonUp += (_, _) => CellClicked?.Invoke(start, end - start);
        }
        return grid;
    }

    private void UpdateHighlight()
    {
        int hs = HighlightOffset, he = HighlightOffset + HighlightLength;
        foreach (var (box, normal, start, end) in _boxes)
        {
            bool hit = hs >= 0 && HighlightLength > 0 && start < he && hs < end;
            box.Background = hit ? HighlightBrush : normal;
        }
    }
}
