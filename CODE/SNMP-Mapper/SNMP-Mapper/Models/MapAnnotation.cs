namespace SNMP_Mapper.Models;

public enum AnnotationKind { Text, Rectangle, Ellipse, Line }

/// <summary>User-drawn documentation element on the network map (map coordinates).</summary>
public class MapAnnotation
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public AnnotationKind Kind { get; set; }
    public double X { get; set; }
    public double Y { get; set; }
    /// <summary>Width/height for shapes, end offset for lines.</summary>
    public double W { get; set; }
    public double H { get; set; }
    public string? Text { get; set; }
    public string Color { get; set; } = "#334155";
    public double FontSize { get; set; } = 16;
}
