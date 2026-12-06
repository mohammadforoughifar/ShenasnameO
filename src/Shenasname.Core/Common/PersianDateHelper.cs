using System.Globalization;

namespace Shenasname.Core.Common;

/// <summary>
/// Single, consistent time handling rule across the application:
/// - Database ALWAYS stores UTC (DateTime with Kind=Utc).
/// - UI converts UTC -> Iran Standard Time (UTC+03:30, no DST since 2022) -> Solar Hijri display.
/// Fixes the 3.5-hour discrepancy between DateTime.Now and DateTime.UtcNow in the legacy app.
/// </summary>
public static class PersianDateHelper
{
    private static readonly PersianCalendar Calendar = new();
    private static readonly TimeSpan IranOffset = TimeSpan.FromHours(3.5);

    public static DateTime IranNow => ToIranTime(DateTime.UtcNow);

    public static DateTime ToIranTime(DateTime utc)
    {
        if (utc == DateTime.MinValue || utc == DateTime.MaxValue) return utc;
        var normalized = utc.Kind == DateTimeKind.Utc ? utc : DateTime.SpecifyKind(utc, DateTimeKind.Utc);
        return DateTime.SpecifyKind(normalized.Add(IranOffset), DateTimeKind.Unspecified);
    }

    public static string ToPersianDate(this DateTime utc)
    {
        if (utc == DateTime.MinValue) return "-";
        var local = ToIranTime(utc);
        return $"{Calendar.GetYear(local):0000}/{Calendar.GetMonth(local):00}/{Calendar.GetDayOfMonth(local):00}";
    }

    public static string ToPersianDateTime(this DateTime utc)
    {
        if (utc == DateTime.MinValue) return "-";
        var local = ToIranTime(utc);
        return $"{Calendar.GetYear(local):0000}/{Calendar.GetMonth(local):00}/{Calendar.GetDayOfMonth(local):00} - {local:HH:mm:ss}";
    }

    public static string ToPersianShortDateTime(this DateTime utc)
    {
        if (utc == DateTime.MinValue) return "-";
        var local = ToIranTime(utc);
        return $"{Calendar.GetYear(local):0000}/{Calendar.GetMonth(local):00}/{Calendar.GetDayOfMonth(local):00} {local:HH:mm}";
    }

    public static string ToPersianFullWithDay(this DateTime utc)
    {
        var local = ToIranTime(utc);
        var dayName = local.DayOfWeek switch
        {
            DayOfWeek.Saturday => "شنبه",
            DayOfWeek.Sunday => "یکشنبه",
            DayOfWeek.Monday => "دوشنبه",
            DayOfWeek.Tuesday => "سه‌شنبه",
            DayOfWeek.Wednesday => "چهارشنبه",
            DayOfWeek.Thursday => "پنجشنبه",
            _ => "جمعه"
        };
        string[] months = ["", "فروردین", "اردیبهشت", "خرداد", "تیر", "مرداد", "شهریور", "مهر", "آبان", "آذر", "دی", "بهمن", "اسفند"];
        return $"{dayName}، {Calendar.GetDayOfMonth(local)} {months[Calendar.GetMonth(local)]} {Calendar.GetYear(local)}";
    }

    public static string ToRelativePersian(this DateTime utc)
    {
        if (utc == DateTime.MinValue) return "-";
        var span = DateTime.UtcNow - (utc.Kind == DateTimeKind.Utc ? utc : DateTime.SpecifyKind(utc, DateTimeKind.Utc));
        if (span.TotalSeconds < 0) return utc.ToPersianShortDateTime();
        if (span.TotalSeconds < 60) return "لحظاتی پیش";
        if (span.TotalMinutes < 60) return $"{(int)span.TotalMinutes} دقیقه پیش";
        if (span.TotalHours < 24) return $"{(int)span.TotalHours} ساعت پیش";
        if (span.TotalDays < 7) return $"{(int)span.TotalDays} روز پیش";
        return utc.ToPersianDate();
    }

    public static string NormalizePersianDigitsAndLetters(string? input)
    {
        if (string.IsNullOrWhiteSpace(input)) return string.Empty;
        Span<char> chars = input.Trim().ToCharArray();
        for (int i = 0; i < chars.Length; i++)
        {
            chars[i] = chars[i] switch
            {
                'ي' => 'ی',
                'ك' => 'ک',
                >= '۰' and <= '۹' => (char)('0' + (chars[i] - '۰')),
                >= '٠' and <= '٩' => (char)('0' + (chars[i] - '٠')),
                _ => chars[i]
            };
        }
        return new string(chars);
    }
}
