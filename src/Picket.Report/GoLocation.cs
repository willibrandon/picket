namespace Picket.Report;

/// <summary>
/// A Go 1.24 <c>*time.Location</c>: a named set of zones and the transitions between them.
/// </summary>
/// <remarks>
/// <para>
/// Locations are compared by reference, as Go compares <c>*Location</c> pointers: <see cref="Utc" /> and
/// <see cref="Local" /> are singletons, <see cref="TryLoad" /> returns a new location on every call, and
/// <see cref="FixedZone" /> shares one location per unnamed whole-hour offset from -12 through +14 hours.
/// </para>
/// <para>
/// <see cref="Local" /> is initialized on first use from the <c>TZ</c> environment variable as Go's <c>initLocal</c>
/// does on Unix (see <see cref="GoLocationLoader" />), or from the Windows time zone settings on Windows.
/// </para>
/// </remarks>
internal sealed class GoLocation
{
    private const long Alpha = long.MinValue;
    private const long Omega = long.MaxValue;
    private const int HoursBeforeUtc = 12;
    private const int HoursAfterUtc = 14;

    private static readonly byte[] s_utcName = "UTC"u8.ToArray();
    private static readonly GoLocation s_utc = new(s_utcName);
    private static readonly GoLocation s_local = new([]);
    private static readonly Lock s_localLock = new();
    private static readonly Lazy<GoLocation[]> s_unnamedFixedZones = new(CreateUnnamedFixedZones);
    private static volatile bool s_localInitialized;

    private byte[] _name;
    private GoLocationZone[] _zones;
    private GoLocationTransition[] _transitions;
    private byte[] _extend;
    private long _cacheStart;
    private long _cacheEnd;
    private GoLocationZone? _cacheZone;

    private GoLocation(byte[] name)
    {
        _name = name;
        _zones = [];
        _transitions = [];
        _extend = [];
    }

    private GoLocation(byte[] name, GoLocationZone[] zones, GoLocationTransition[] transitions, byte[] extend)
    {
        _name = name;
        _zones = zones;
        _transitions = transitions;
        _extend = extend;
    }

    /// <summary>Gets Go's <c>time.UTC</c>.</summary>
    internal static GoLocation Utc => s_utc;

    /// <summary>Gets Go's <c>time.Local</c>, initialized on first use.</summary>
    internal static GoLocation Local => s_local;

    /// <summary>Gets the error text Go's <c>LoadLocation</c> returns for names with <c>..</c> or a leading slash.</summary>
    internal static ReadOnlySpan<byte> InvalidLocationNameError => "time: invalid location name"u8;

    /// <summary>Gets the error text Go's <c>LoadLocationFromTZData</c> returns for malformed data.</summary>
    internal static ReadOnlySpan<byte> MalformedDataError => "malformed time zone information"u8;

    /// <summary>Returns the location name, as Go's <c>Location.String</c> does.</summary>
    /// <returns>The name bytes, such as <c>Local</c>, <c>UTC</c>, or <c>America/New_York</c>.</returns>
    internal byte[] String()
    {
        return [.. Get()._name];
    }

    /// <summary>Returns the name of a possibly nil location; Go treats a nil <c>*Location</c> as UTC.</summary>
    /// <param name="location">The location, or <see langword="null" /> for Go's nil.</param>
    /// <returns>The name bytes.</returns>
    internal static byte[] String(GoLocation? location)
    {
        return (location ?? s_utc).String();
    }

    /// <summary>Returns the location name as text.</summary>
    /// <returns>The name.</returns>
    public override string ToString()
    {
        return System.Text.Encoding.UTF8.GetString(Get()._name);
    }

    /// <summary>Creates a location with one fixed offset, as Go's <c>time.FixedZone</c> does.</summary>
    /// <param name="name">The name and abbreviation bytes.</param>
    /// <param name="offset">The offset in seconds east of UTC.</param>
    /// <returns>The location.</returns>
    internal static GoLocation FixedZone(ReadOnlySpan<byte> name, int offset)
    {
        int hour = offset / 60 / 60;
        if (name.IsEmpty && hour >= -HoursBeforeUtc && hour <= HoursAfterUtc && hour * 60 * 60 == offset)
        {
            return s_unnamedFixedZones.Value[hour + HoursBeforeUtc];
        }

        return CreateFixedZone(name.ToArray(), offset);
    }

    /// <summary>Loads a location by name, as Go's <c>time.LoadLocation</c> does.</summary>
    /// <param name="name">The name bytes, such as <c>America/New_York</c>, <c>UTC</c>, or <c>Local</c>.</param>
    /// <param name="location">The location.</param>
    /// <param name="error">The Go error text, such as <c>unknown time zone Mars/Base</c>.</param>
    /// <returns><see langword="true" /> on success.</returns>
    internal static bool TryLoad(ReadOnlySpan<byte> name, out GoLocation? location, out byte[]? error)
    {
        return GoLocationLoader.TryLoadLocation(name, out location, out error);
    }

    /// <summary>Parses TZif data, as Go's <c>time.LoadLocationFromTZData</c> does.</summary>
    /// <param name="name">The location name bytes.</param>
    /// <param name="data">The TZif bytes.</param>
    /// <param name="location">The location.</param>
    /// <param name="error">The Go error text.</param>
    /// <returns><see langword="true" /> on success.</returns>
    internal static bool TryLoadFromTZData(ReadOnlySpan<byte> name, ReadOnlySpan<byte> data, out GoLocation? location, out byte[]? error)
    {
        location = ParseTZData(name, data);
        error = location is null ? MalformedDataError.ToArray() : null;
        return location is not null;
    }

    /// <summary>
    /// Makes <see cref="Local" /> a copy of a zone named <c>Local</c>, as Go's <c>time.Local</c> is when
    /// <c>/etc/localtime</c> holds that zone. Tests call it once, before any test runs, to replay Go output captured in a
    /// known zone on any machine.
    /// </summary>
    /// <param name="zone">The zone.</param>
    internal static void InitializeLocalForTesting(GoLocation zone)
    {
        lock (s_localLock)
        {
            s_local.CopyFrom(zone, "Local"u8.ToArray());
            s_localInitialized = true;
        }
    }

    /// <summary>Creates a location initialized the way Go initializes <c>time.Local</c> on Unix for a <c>TZ</c> value.</summary>
    /// <param name="tz">The <c>TZ</c> value, or <see langword="null" /> when the variable is unset.</param>
    /// <returns>A new location; it is not <see cref="Local" />, so <c>GoString</c> does not print <c>time.Local</c>.</returns>
    internal static GoLocation CreateUnixLocal(string? tz)
    {
        var location = new GoLocation([]);
        GoLocationLoader.InitializeUnixLocal(location, tz);
        return location;
    }

    /// <summary>Gets the zone in effect at a Unix second, as Go's <c>Location.lookup</c> does.</summary>
    /// <param name="sec">The Unix second.</param>
    /// <returns>The zone.</returns>
    internal GoLocationLookup Lookup(long sec)
    {
        GoLocation l = Get();
        if (l._zones.Length == 0)
        {
            return new GoLocationLookup(s_utcName, 0, Alpha, Omega, false);
        }

        if (l._cacheZone is { } cached && l._cacheStart <= sec && sec < l._cacheEnd)
        {
            return new GoLocationLookup(cached.Name, cached.Offset, l._cacheStart, l._cacheEnd, cached.IsDst);
        }

        GoLocationTransition[] transitions = l._transitions;
        if (transitions.Length == 0 || sec < transitions[0].When)
        {
            GoLocationZone first = l._zones[l.LookupFirstZone()];
            long firstEnd = transitions.Length > 0 ? transitions[0].When : Omega;
            return new GoLocationLookup(first.Name, first.Offset, Alpha, firstEnd, first.IsDst);
        }

        long end = Omega;
        int lo = 0;
        int hi = transitions.Length;
        while (hi - lo > 1)
        {
            int m = (int)((uint)(lo + hi) >> 1);
            long limit = transitions[m].When;
            if (sec < limit)
            {
                end = limit;
                hi = m;
            }
            else
            {
                lo = m;
            }
        }

        GoLocationZone zone = l._zones[transitions[lo].Index];
        long start = transitions[lo].When;
        if (lo == transitions.Length - 1 && l._extend.Length != 0
            && GoLocationTzset.TryLookup(l._extend, start, sec, out GoLocationLookup extended))
        {
            return extended;
        }

        return new GoLocationLookup(zone.Name, zone.Offset, start, end, zone.IsDst);
    }

    /// <summary>Gets the offset of a zone abbreviation near an instant, as Go's <c>Location.lookupName</c> does.</summary>
    /// <param name="name">The abbreviation bytes.</param>
    /// <param name="unix">The Unix second, read as if the zone were UTC.</param>
    /// <param name="offset">The offset in seconds east of UTC.</param>
    /// <returns><see langword="true" /> when the location has a zone with the abbreviation.</returns>
    internal bool TryLookupName(ReadOnlySpan<byte> name, long unix, out int offset)
    {
        GoLocation l = Get();
        foreach (GoLocationZone zone in l._zones)
        {
            if (name.SequenceEqual(zone.Name))
            {
                GoLocationLookup found = l.Lookup(unchecked(unix - zone.Offset));
                if (found.Name.AsSpan().SequenceEqual(zone.Name))
                {
                    offset = found.Offset;
                    return true;
                }
            }
        }

        foreach (GoLocationZone zone in l._zones)
        {
            if (name.SequenceEqual(zone.Name))
            {
                offset = zone.Offset;
                return true;
            }
        }

        offset = 0;
        return false;
    }

    /// <summary>Gets the raw name bytes without copying.</summary>
    /// <returns>The name.</returns>
    internal ReadOnlySpan<byte> NameSpan()
    {
        return Get()._name;
    }

    /// <summary>Parses TZif data into a location, or returns <see langword="null" /> for malformed data.</summary>
    /// <param name="name">The location name.</param>
    /// <param name="data">The TZif bytes.</param>
    /// <returns>The location.</returns>
    internal static GoLocation? ParseTZData(ReadOnlySpan<byte> name, ReadOnlySpan<byte> data)
    {
        var reader = new GoTimeZoneDataReader(data);
        if (!reader.Read(4).SequenceEqual("TZif"u8))
        {
            return null;
        }

        ReadOnlySpan<byte> header = reader.Read(16);
        if (header.Length != 16)
        {
            return null;
        }

        int version = header[0] switch
        {
            0 => 1,
            (byte)'2' => 2,
            (byte)'3' => 3,
            _ => 0,
        };
        if (version == 0)
        {
            return null;
        }

        Span<long> counts = stackalloc long[6];
        if (!ReadCounts(ref reader, counts))
        {
            return null;
        }

        const int UtcLocalCount = 0;
        const int StdWallCount = 1;
        const int LeapCount = 2;
        const int TimeCount = 3;
        const int ZoneCount = 4;
        const int CharCount = 5;
        bool is64 = false;
        if (version > 1)
        {
            long skip = (counts[TimeCount] * 4) + counts[TimeCount] + (counts[ZoneCount] * 6) + counts[CharCount]
                + (counts[LeapCount] * 8) + counts[StdWallCount] + counts[UtcLocalCount] + 4 + 16;
            reader.Read(skip);
            is64 = true;
            if (!ReadCounts(ref reader, counts))
            {
                return null;
            }
        }

        int size = is64 ? 8 : 4;
        var transitionTimes = new GoTimeZoneDataReader(reader.Read(counts[TimeCount] * size));
        ReadOnlySpan<byte> transitionZones = reader.Read(counts[TimeCount]);
        var zoneData = new GoTimeZoneDataReader(reader.Read(counts[ZoneCount] * 6));
        ReadOnlySpan<byte> abbreviations = reader.Read(counts[CharCount]);
        reader.Read(counts[LeapCount] * (size + 4));
        reader.Read(counts[StdWallCount]);
        reader.Read(counts[UtcLocalCount]);
        if (reader.Failed)
        {
            return null;
        }

        byte[] extend = [];
        ReadOnlySpan<byte> rest = reader.Rest();
        if (rest.Length > 2 && rest[0] == '\n' && rest[^1] == '\n')
        {
            extend = rest[1..^1].ToArray();
        }

        long zoneCount = counts[ZoneCount];
        if (zoneCount == 0)
        {
            return null;
        }

        var zones = new GoLocationZone[zoneCount];
        for (int i = 0; i < zones.Length; i++)
        {
            if (!zoneData.TryBig4(out uint offset) || !zoneData.TryByte(out byte isDst)
                || !zoneData.TryByte(out byte abbreviationIndex) || abbreviationIndex >= abbreviations.Length)
            {
                return null;
            }

            ReadOnlySpan<byte> abbreviation = abbreviations[abbreviationIndex..];
            int terminator = abbreviation.IndexOf((byte)0);
            if (terminator >= 0)
            {
                abbreviation = abbreviation[..terminator];
            }

            zones[i] = new GoLocationZone(abbreviation.ToArray(), (int)offset, isDst != 0);
        }

        var transitions = new GoLocationTransition[counts[TimeCount]];
        for (int i = 0; i < transitions.Length; i++)
        {
            long when;
            if (!is64)
            {
                if (!transitionTimes.TryBig4(out uint when4))
                {
                    return null;
                }

                when = (int)when4;
            }
            else
            {
                if (!transitionTimes.TryBig8(out ulong when8))
                {
                    return null;
                }

                when = (long)when8;
            }

            if (transitionZones[i] >= zones.Length)
            {
                return null;
            }

            transitions[i] = new GoLocationTransition(when, transitionZones[i]);
        }

        if (transitions.Length == 0)
        {
            transitions = [new GoLocationTransition(Alpha, 0)];
        }

        var location = new GoLocation(name.ToArray(), zones, transitions, extend);
        location.FillCache(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        return location;
    }

    /// <summary>Copies another location into this one, as Go's <c>localLoc = *z</c> does.</summary>
    /// <param name="other">The source location.</param>
    /// <param name="name">The name to give this location.</param>
    internal void CopyFrom(GoLocation other, byte[] name)
    {
        _name = name;
        _zones = other._zones;
        _transitions = other._transitions;
        _extend = other._extend;
        _cacheStart = other._cacheStart;
        _cacheEnd = other._cacheEnd;
        _cacheZone = other._cacheZone;
    }

    /// <summary>Sets the name only, as Go's fallback <c>localLoc.name = "UTC"</c> does.</summary>
    /// <param name="name">The name.</param>
    internal void SetName(byte[] name)
    {
        _name = name;
    }

    /// <summary>Fills this location with zones and transitions computed outside TZif data (Windows).</summary>
    /// <param name="name">The name.</param>
    /// <param name="zones">The zones.</param>
    /// <param name="transitions">The transitions.</param>
    /// <param name="cacheZone">The cached zone, or <see langword="null" />.</param>
    internal void SetZones(byte[] name, GoLocationZone[] zones, GoLocationTransition[] transitions, GoLocationZone? cacheZone)
    {
        _name = name;
        _zones = zones;
        _transitions = transitions;
        _extend = [];
        _cacheZone = cacheZone;
        _cacheStart = cacheZone is null ? 0 : Alpha;
        _cacheEnd = cacheZone is null ? 0 : Omega;
    }

    private GoLocation Get()
    {
        if (ReferenceEquals(this, s_local) && !s_localInitialized)
        {
            InitializeLocal();
        }

        return this;
    }

    private static void InitializeLocal()
    {
        lock (s_localLock)
        {
            if (s_localInitialized)
            {
                return;
            }

            if (OperatingSystem.IsWindows())
            {
                GoLocationWindows.InitializeLocal(s_local);
            }
            else
            {
                GoLocationLoader.InitializeUnixLocal(s_local, Environment.GetEnvironmentVariable("TZ"));
            }

            s_localInitialized = true;
        }
    }

    private static bool ReadCounts(ref GoTimeZoneDataReader reader, scoped Span<long> counts)
    {
        for (int i = 0; i < counts.Length; i++)
        {
            if (!reader.TryBig4(out uint count))
            {
                return false;
            }

            counts[i] = count;
        }

        return true;
    }

    private void FillCache(long now)
    {
        GoLocationTransition[] transitions = _transitions;
        for (int i = 0; i < transitions.Length; i++)
        {
            if (transitions[i].When <= now && (i + 1 == transitions.Length || now < transitions[i + 1].When))
            {
                _cacheStart = transitions[i].When;
                _cacheEnd = Omega;
                _cacheZone = _zones[transitions[i].Index];
                if (i + 1 < transitions.Length)
                {
                    _cacheEnd = transitions[i + 1].When;
                }
                else if (_extend.Length != 0
                    && GoLocationTzset.TryLookup(_extend, _cacheStart, now, out GoLocationLookup extended))
                {
                    _cacheStart = extended.Start;
                    _cacheEnd = extended.End;
                    _cacheZone = FindZone(extended) ?? new GoLocationZone(extended.Name, extended.Offset, extended.IsDst);
                }

                break;
            }
        }
    }

    private GoLocationZone? FindZone(GoLocationLookup lookup)
    {
        foreach (GoLocationZone zone in _zones)
        {
            if (zone.Offset == lookup.Offset && zone.IsDst == lookup.IsDst && zone.Name.AsSpan().SequenceEqual(lookup.Name))
            {
                return zone;
            }
        }

        return null;
    }

    private int LookupFirstZone()
    {
        if (!FirstZoneUsed())
        {
            return 0;
        }

        if (_transitions.Length > 0 && _zones[_transitions[0].Index].IsDst)
        {
            for (int zi = _transitions[0].Index - 1; zi >= 0; zi--)
            {
                if (!_zones[zi].IsDst)
                {
                    return zi;
                }
            }
        }

        for (int zi = 0; zi < _zones.Length; zi++)
        {
            if (!_zones[zi].IsDst)
            {
                return zi;
            }
        }

        return 0;
    }

    private bool FirstZoneUsed()
    {
        foreach (GoLocationTransition transition in _transitions)
        {
            if (transition.Index == 0)
            {
                return true;
            }
        }

        return false;
    }

    private static GoLocation CreateFixedZone(byte[] name, int offset)
    {
        var zone = new GoLocationZone(name, offset, false);
        var location = new GoLocation(name, [zone], [new GoLocationTransition(Alpha, 0)], [])
        {
            _cacheStart = Alpha,
            _cacheEnd = Omega,
            _cacheZone = zone,
        };
        return location;
    }

    private static GoLocation[] CreateUnnamedFixedZones()
    {
        var zones = new GoLocation[HoursBeforeUtc + 1 + HoursAfterUtc];
        for (int hour = -HoursBeforeUtc; hour <= HoursAfterUtc; hour++)
        {
            zones[hour + HoursBeforeUtc] = CreateFixedZone([], hour * 60 * 60);
        }

        return zones;
    }
}
