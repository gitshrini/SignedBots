using System.Globalization;
using System.Text;

namespace SignedBots;

/// <summary>An unquoted structured field token, kept apart from quoted strings.</summary>
internal sealed record Token(string Value);

internal sealed record Item(object Value, IReadOnlyList<KeyValuePair<string, object>> Parameters);

/// <summary>A dictionary member: either an inner list or a single item.</summary>
internal sealed record Member(IReadOnlyList<Item>? List, Item? Item, IReadOnlyList<KeyValuePair<string, object>> Parameters);

/// <summary>
/// The subset of RFC 8941 that request signatures use. It is stricter than the RFC in two places:
/// repeated keys and decimals are refused, so there is only one way to read a header.
/// </summary>
internal sealed class StructuredFieldParser
{
    private readonly string _s;
    private int _i;

    private StructuredFieldParser(string s) => _s = s;

    public static Dictionary<string, Member> ParseDictionary(string text)
    {
        var p = new StructuredFieldParser(text.Trim(' '));
        var result = new Dictionary<string, Member>(StringComparer.Ordinal);
        while (!p.AtEnd)
        {
            var key = p.ReadKey();
            Member member;
            if (p.TryTake('='))
            {
                member = p.Peek() == '(' ? p.ReadInnerList() : p.ReadItemMember();
            }
            else
            {
                var parameters = p.ReadParameters();
                member = new Member(null, new Item(true, parameters), parameters);
            }

            if (!result.TryAdd(key, member))
            {
                throw new FormatException("Repeated dictionary key.");
            }

            p.SkipWhitespace();
            if (p.AtEnd)
            {
                break;
            }

            p.Expect(',');
            p.SkipWhitespace();
            if (p.AtEnd)
            {
                throw new FormatException("Trailing comma.");
            }
        }

        return result;
    }

    public static Item ParseItem(string text)
    {
        var p = new StructuredFieldParser(text.Trim(' '));
        var item = p.ReadItem();
        return p.AtEnd ? item : throw new FormatException("Unexpected text after item.");
    }

    public static string Serialize(Member member)
    {
        var sb = new StringBuilder();
        if (member.List is null)
        {
            WriteItem(sb, member.Item!);
            return sb.ToString();
        }

        sb.Append('(');
        for (var i = 0; i < member.List.Count; i++)
        {
            if (i > 0)
            {
                sb.Append(' ');
            }

            WriteItem(sb, member.List[i]);
        }

        sb.Append(')');
        WriteParameters(sb, member.Parameters);
        return sb.ToString();
    }

    public static string Serialize(Item item)
    {
        var sb = new StringBuilder();
        WriteItem(sb, item);
        return sb.ToString();
    }

    private static void WriteItem(StringBuilder sb, Item item)
    {
        WriteBare(sb, item.Value);
        WriteParameters(sb, item.Parameters);
    }

    private static void WriteParameters(StringBuilder sb, IReadOnlyList<KeyValuePair<string, object>> parameters)
    {
        foreach (var (key, value) in parameters)
        {
            sb.Append(';').Append(key);
            if (value is not true)
            {
                sb.Append('=');
                WriteBare(sb, value);
            }
        }
    }

    private static void WriteBare(StringBuilder sb, object value)
    {
        switch (value)
        {
            case bool b:
                sb.Append(b ? "?1" : "?0");
                break;
            case long n:
                sb.Append(n.ToString(CultureInfo.InvariantCulture));
                break;
            case string s:
                sb.Append('"').Append(s.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal)).Append('"');
                break;
            case Token t:
                sb.Append(t.Value);
                break;
            case byte[] bytes:
                sb.Append(':').Append(Convert.ToBase64String(bytes)).Append(':');
                break;
            default:
                throw new InvalidOperationException("Unknown value type.");
        }
    }

    private bool AtEnd => _i >= _s.Length;

    private char Peek() => _i < _s.Length ? _s[_i] : '\0';

    private bool TryTake(char c)
    {
        if (Peek() != c || AtEnd)
        {
            return false;
        }

        _i++;
        return true;
    }

    private void Expect(char c)
    {
        if (!TryTake(c))
        {
            throw new FormatException($"Expected '{c}'.");
        }
    }

    private void SkipWhitespace()
    {
        while (Peek() is ' ' or '\t')
        {
            _i++;
        }
    }

    private void SkipSpaces()
    {
        while (Peek() == ' ')
        {
            _i++;
        }
    }

    private string ReadKey()
    {
        var start = _i;
        if (!(char.IsAsciiLetterLower(Peek()) || Peek() == '*'))
        {
            throw new FormatException("Invalid key.");
        }

        while (char.IsAsciiLetterLower(Peek()) || char.IsAsciiDigit(Peek()) || Peek() is '_' or '-' or '.' or '*')
        {
            _i++;
        }

        return _s[start.._i];
    }

    private Member ReadItemMember()
    {
        var item = ReadItem();
        return new Member(null, item, item.Parameters);
    }

    private Member ReadInnerList()
    {
        Expect('(');
        var items = new List<Item>();
        while (true)
        {
            SkipSpaces();
            if (TryTake(')'))
            {
                return new Member(items, null, ReadParameters());
            }

            items.Add(ReadItem());
            if (Peek() is not (' ' or ')'))
            {
                throw new FormatException("Invalid inner list.");
            }
        }
    }

    private Item ReadItem()
    {
        var value = ReadBare();
        return new Item(value, ReadParameters());
    }

    private List<KeyValuePair<string, object>> ReadParameters()
    {
        var result = new List<KeyValuePair<string, object>>();
        while (TryTake(';'))
        {
            SkipSpaces();
            var key = ReadKey();
            if (result.Exists(p => p.Key == key))
            {
                throw new FormatException("Repeated parameter.");
            }

            result.Add(new(key, TryTake('=') ? ReadBare() : true));
        }

        return result;
    }

    private object ReadBare()
    {
        var c = Peek();
        if (c == '"')
        {
            return ReadString();
        }

        if (c == ':')
        {
            return ReadBytes();
        }

        if (c == '-' || char.IsAsciiDigit(c))
        {
            return ReadInteger();
        }

        if (c == '?')
        {
            _i++;
            return TryTake('1') || (TryTake('0') ? false : throw new FormatException("Invalid boolean."));
        }

        if (char.IsAsciiLetter(c) || c == '*')
        {
            var start = _i;
            while (char.IsAsciiLetterOrDigit(Peek()) || (Peek() != '\0' && "!#$%&'*+-.^_`|~:/".Contains(Peek(), StringComparison.Ordinal)))
            {
                _i++;
            }

            return new Token(_s[start.._i]);
        }

        throw new FormatException("Invalid value.");
    }

    private string ReadString()
    {
        Expect('"');
        var sb = new StringBuilder();
        while (!AtEnd)
        {
            var c = _s[_i++];
            if (c == '"')
            {
                return sb.ToString();
            }

            if (c == '\\')
            {
                if (Peek() is not ('"' or '\\'))
                {
                    throw new FormatException("Invalid escape.");
                }

                c = _s[_i++];
            }
            else if (c is < ' ' or > '~')
            {
                throw new FormatException("Invalid character in string.");
            }

            sb.Append(c);
        }

        throw new FormatException("Unterminated string.");
    }

    private byte[] ReadBytes()
    {
        Expect(':');
        var end = _s.IndexOf(':', _i);
        if (end < 0)
        {
            throw new FormatException("Unterminated byte sequence.");
        }

        var text = _s[_i..end];
        _i = end + 1;
        var bytes = Convert.FromBase64String(text);
        return Convert.ToBase64String(bytes) == text ? bytes : throw new FormatException("Non-canonical base64.");
    }

    private long ReadInteger()
    {
        var start = _i;
        TryTake('-');
        var digits = _i;
        while (char.IsAsciiDigit(Peek()))
        {
            _i++;
        }

        if (_i == digits || _i - digits > 15 || Peek() == '.')
        {
            throw new FormatException("Invalid integer.");
        }

        return long.Parse(_s[start.._i], CultureInfo.InvariantCulture);
    }
}
