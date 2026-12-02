using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;

namespace Jellyfin.Plugin.StatocystRelay.Pairing;

/// <summary>
/// TLS 1.3 server for ALPN <c>statocyst-pair/1</c>. .NET's SslStream exposes no RFC 9266 tls-exporter value, so the
/// pairing endpoint runs BouncyCastle's TLS server with the plugin identity key and the ACME chain; the normal mTLS
/// path stays on SslStream. Blocking I/O: call from a worker thread.
/// </summary>
public static class PairingTls
{
    private static readonly ProtocolName PairName = ProtocolName.AsUtf8Encoding(AlpnPeek.PairProtocol);

    /// <summary>An established pairing TLS connection.</summary>
    /// <param name="Protocol">Protocol object (dispose to close).</param>
    /// <param name="Exporter">RFC 9266 tls-exporter value (32 bytes).</param>
    public sealed record Connection(TlsServerProtocol Protocol, byte[] Exporter);

    /// <summary>Runs the TLS handshake on <paramref name="io"/>.</summary>
    /// <param name="io">Transport (the ClientHello bytes must be replayable).</param>
    /// <param name="chainDer">Certificate chain, leaf first.</param>
    /// <param name="pkcs8Key">Leaf private key, PKCS#8.</param>
    /// <returns>The connection.</returns>
    public static Connection Accept(Stream io, IReadOnlyList<byte[]> chainDer, byte[] pkcs8Key)
    {
        var crypto = new BcTlsCrypto(new SecureRandom());
        var entries = chainDer.Select(d => new CertificateEntry(new BcTlsCertificate(crypto, d), null)).ToArray();
        var cert = new Certificate(TlsUtilities.EmptyBytes, entries);
        var key = PrivateKeyFactory.CreateKey(pkcs8Key);
        var server = new Server(crypto, cert, key);
        var proto = new TlsServerProtocol(io);
        proto.Accept(server);
        return new Connection(proto, server.Exported ?? throw new TlsFatalAlert(AlertDescription.internal_error));
    }

    private sealed class Server : DefaultTlsServer
    {
        private readonly BcTlsCrypto _crypto;
        private readonly Certificate _cert;
        private readonly AsymmetricKeyParameter _key;

        public Server(BcTlsCrypto crypto, Certificate cert, AsymmetricKeyParameter key)
            : base(crypto)
        {
            _crypto = crypto;
            _cert = cert;
            _key = key;
        }

        public byte[]? Exported { get; private set; }

        public override TlsCredentials GetCredentials() =>
            new BcDefaultTlsCredentialedSigner(
                new TlsCryptoParameters(m_context),
                _crypto,
                _key,
                _cert,
                SignatureAndHashAlgorithm.GetInstance(HashAlgorithm.sha256, SignatureAlgorithm.ecdsa));

        public override void NotifyHandshakeComplete()
        {
            base.NotifyHandshakeComplete();
            Exported = m_context.ExportChannelBinding(ChannelBinding.tls_exporter);
        }

        protected override ProtocolVersion[] GetSupportedVersions() => ProtocolVersion.TLSv13.Only();

        protected override int[] GetSupportedCipherSuites() => new[] { CipherSuite.TLS_AES_128_GCM_SHA256, CipherSuite.TLS_AES_256_GCM_SHA384 };

        protected override IList<ProtocolName> GetProtocolNames() => new List<ProtocolName> { PairName };
    }
}
