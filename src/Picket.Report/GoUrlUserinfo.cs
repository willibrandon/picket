using Picket.Engine;

namespace Picket.Report;

/// <summary>
/// The user name and optional password of a URL, as Go's <c>*url.Userinfo</c> holds them.
/// </summary>
internal sealed class GoUrlUserinfo
{
    private GoUrlUserinfo(byte[] username, byte[] password, bool passwordSet)
    {
        Username = username;
        Password = password;
        PasswordSet = passwordSet;
    }

    /// <summary>Gets the unescaped user name.</summary>
    internal byte[] Username { get; }

    /// <summary>Gets the unescaped password, or empty when none is set.</summary>
    internal byte[] Password { get; }

    /// <summary>Gets whether a password is set, even an empty one.</summary>
    internal bool PasswordSet { get; }

    /// <summary>Creates user information with no password, as <c>url.User</c> does.</summary>
    /// <param name="username">The user name.</param>
    /// <returns>The user information.</returns>
    internal static GoUrlUserinfo User(ReadOnlySpan<byte> username)
    {
        return new GoUrlUserinfo(username.ToArray(), [], passwordSet: false);
    }

    /// <summary>Creates user information with a password, as <c>url.UserPassword</c> does.</summary>
    /// <param name="username">The user name.</param>
    /// <param name="password">The password.</param>
    /// <returns>The user information.</returns>
    internal static GoUrlUserinfo UserPassword(ReadOnlySpan<byte> username, ReadOnlySpan<byte> password)
    {
        return new GoUrlUserinfo(username.ToArray(), password.ToArray(), passwordSet: true);
    }

    /// <summary>Returns the escaped <c>username[:password]</c> form, as <c>(*url.Userinfo).String</c> does.</summary>
    /// <returns>The escaped bytes.</returns>
    internal byte[] ToGoString()
    {
        var builder = new GoByteBuilder(Username.Length + Password.Length + 8);
        builder.Append(GoUrlEscaping.Escape(Username, GoUrlEncodingMode.UserPassword));
        if (PasswordSet)
        {
            builder.Append((byte)':');
            builder.Append(GoUrlEscaping.Escape(Password, GoUrlEncodingMode.UserPassword));
        }

        return builder.ToArray();
    }
}
