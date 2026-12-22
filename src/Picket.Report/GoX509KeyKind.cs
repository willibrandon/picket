namespace Picket.Report;

/// <summary>The Go key types Sprig's crypto functions can produce or parse.</summary>
internal enum GoX509KeyKind
{
    /// <summary><c>*rsa.PrivateKey</c> or <c>*rsa.PublicKey</c>.</summary>
    Rsa,

    /// <summary><c>*ecdsa.PrivateKey</c> or <c>*ecdsa.PublicKey</c>.</summary>
    Ecdsa,

    /// <summary><c>ed25519.PrivateKey</c> or <c>ed25519.PublicKey</c>.</summary>
    Ed25519,

    /// <summary><c>*dsa.PrivateKey</c> or <c>*dsa.PublicKey</c>.</summary>
    Dsa,

    /// <summary><c>*ecdh.PrivateKey</c> or <c>*ecdh.PublicKey</c> on X25519.</summary>
    X25519,
}
