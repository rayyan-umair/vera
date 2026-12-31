using System.Text;

namespace Vera.Core;

/// <summary>One CSV line into its fields: quotes protect commas and are doubled inside, as spreadsheets write them.</summary>
public static class Csv
{
    public static List<string> Row(string line)
    {
        var list = new List<string>();
        var sb = new StringBuilder();
        var quoted = false;
        for (var i = 0; i < line.Length; i++)
        {
            var c = line[i];
            if (quoted)
            {
                if (c != '"') sb.Append(c);
                else if (i + 1 < line.Length && line[i + 1] == '"') { sb.Append('"'); i++; }
                else quoted = false;
            }
            else if (c == '"' && sb.ToString().Trim().Length == 0) { sb.Clear(); quoted = true; }
            else if (c == ',') { list.Add(sb.ToString()); sb.Clear(); }
            else sb.Append(c);
        }
        list.Add(sb.ToString());
        return list;
    }
}
