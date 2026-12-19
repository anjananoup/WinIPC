using System;
using System.Linq;
using System.Threading.Tasks;
using WinIPC.Protocol;
using WinIPC.Sessions;
using WinIPC.Windows;
using WinIPC.Windows.Security;
using Xunit;

namespace WinIPC.Tests;

/// <summary>AES-GCM frame tags through Windows CNG, used by the netstandard2.0 build (.NET Framework).</summary>
public class CngAesGcmTests
{
    [WindowsFact]
    public void Cng_aes_gcm_is_available_and_registered_where_needed()
    {
        Assert.True(CngAesGcm.IsAvailable);

        // The named-pipe transport registers it (on .NET 8 the build's own AES-GCM is used, and both are available).
        _ = new NamedPipeTransport();
        Assert.True(FrameMac.AesGcmSupported);
    }

    [WindowsFact]
    public void Cng_gives_the_same_frame_tag_as_the_net8_build()
    {
        // Computed with the .NET 8 build's AesGcm: key 00..1f, a Request with sequence 42, action "act" and 1000 bytes.
        byte[] expected = Convert.FromBase64String("t9czjP7jeLQ9OM03KTi5Wg==");
        byte[] key = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        byte[] payload = Enumerable.Range(0, 1000).Select(i => (byte)(i * 7)).ToArray();
        using FrameMac mac = CngAesGcm.Create(key, new byte[32]);
        byte[] frame = FrameCodec.Encode(FrameKind.Request, FrameFlags.None, 42, 7, 0, FrameCodec.EncodeAction("act"), payload, mac);
        Assert.Equal(expected, frame.AsSpan(frame.Length - FrameMac.TagSize).ToArray());
    }

    [WindowsFact]
    public void Cng_tags_verify_and_catch_any_changed_byte()
    {
        byte[] k1 = Bytes(32, 1);
        byte[] k2 = Bytes(32, 2);
        using FrameMac sender = CngAesGcm.Create(k1, k2);
        using FrameMac receiver = CngAesGcm.Create(k2, k1);
        byte[] action = FrameCodec.EncodeAction("act");
        foreach (int length in new[] { 0, 1, 2, 100, 70_000 })
        {
            byte[] payload = Bytes(length, length);
            byte[] frame = FrameCodec.Encode(FrameKind.Request, FrameFlags.None, 42, 7, 0, action, payload, sender);
            int frameLength = frame.Length - FrameMac.TagSize;
            byte[] header = frame.AsSpan(0, FrameCodec.HeaderSize).ToArray();
            byte[] tag = frame.AsSpan(frameLength).ToArray();
            Assert.True(receiver.Verify(header, action, payload, length, tag));
            Assert.True(receiver.VerifyContiguous(frame, 0, frameLength));

            for (int i = 0; i < frame.Length; i += Math.Max(1, frame.Length / 97))
            {
                byte[] bad = (byte[])frame.Clone();
                bad[i] ^= 0x20;
                Assert.False(receiver.VerifyContiguous(bad, 0, frameLength));
            }
        }
    }

#if NET
    [WindowsFact]
    public void Cng_and_the_net8_build_verify_each_other()
    {
        byte[] k1 = Bytes(32, 3);
        byte[] k2 = Bytes(32, 4);
        using FrameMac cng = CngAesGcm.Create(k1, k2);
        using FrameMac managed = new GcmFrameMac(k2, k1);
        byte[] action = FrameCodec.EncodeAction("prices");
        foreach (int length in new[] { 0, 1, 31, 4096, 300_000 })
        {
            byte[] payload = Bytes(length, length + 1);
            byte[] fromCng = FrameCodec.Encode(FrameKind.Event, FrameFlags.None, length + 1, 0, 0, action, payload, cng);
            Assert.True(managed.VerifyContiguous(fromCng, 0, fromCng.Length - FrameMac.TagSize));
            byte[] fromManaged = FrameCodec.Encode(FrameKind.Event, FrameFlags.None, length + 2, 0, 0, action, payload, managed);
            Assert.True(cng.VerifyContiguous(fromManaged, 0, fromManaged.Length - FrameMac.TagSize));
        }
    }
#endif

    [WindowsFact]
    public async Task Named_pipe_sessions_agree_on_aes_gcm_on_every_build()
    {
        string name = "winipc-test-" + Guid.NewGuid().ToString("N");
        using IpcHost host = new IpcHostBuilder(name).UseNamedPipes().Build();
        host.Requests.Handle("echo", IpcSerializers.Bytes, IpcSerializers.Bytes, (byte[] body, IpcRequestContext _) => body);
        await host.StartAsync();
        using IpcClient client = new IpcClientBuilder(name).UseNamedPipes().Build();
        await client.ConnectAsync();
        foreach (int size in new[] { 10, 200_000 })
        {
            byte[] body = Bytes(size, size);
            IpcResult<byte[]> echoed = await client.Requests.SendAsync("echo", body, IpcSerializers.Bytes, IpcSerializers.Bytes);
            Assert.Equal(body, echoed.Value);
        }

        // After a request has been answered, the host's session surely exists.
        Assert.Equal(IpcMessageIntegrity.AesGcm, ((IpcSession)client.Session!).Integrity);
        Assert.Equal(IpcMessageIntegrity.AesGcm, ((IpcSession)host.Sessions.Single()).Integrity);
    }

    [WindowsFact]
    public void Cng_encryption_is_available_and_registered_where_needed()
    {
        Assert.True(CngAesGcm.EncryptionAvailable);
        _ = new NamedPipeTransport();
        Assert.True(FrameMac.EncryptionSupported);
    }

    [WindowsFact]
    public void Cng_ciphers_decrypt_each_other_and_refuse_changed_bytes()
    {
        byte[] k1 = Bytes(32, 5);
        byte[] k2 = Bytes(32, 6);
        using FrameMac sender = CngAesGcm.CreateCipher(k1, k2);
        using FrameMac receiver = CngAesGcm.CreateCipher(k2, k1);
        byte[] action = FrameCodec.EncodeAction("secret");
        foreach (int length in new[] { 0, 1, 100, 70_000 })
        {
            byte[] payload = Bytes(length, length);
            byte[] plain = FrameCodec.Encode(FrameKind.Request, FrameFlags.None, 9, 7, 0, action, payload);
            byte[] frame = FrameCodec.Encode(FrameKind.Request, FrameFlags.None, 9, 7, 0, action, payload, sender);
            int frameLength = frame.Length - FrameMac.TagSize;
            Assert.NotEqual(plain, frame.AsSpan(0, frameLength).ToArray());

            byte[] header = frame.AsSpan(0, FrameCodec.HeaderSize).ToArray();
            byte[] actionPart = frame.AsSpan(FrameCodec.HeaderSize, action.Length).ToArray();
            byte[] payloadPart = frame.AsSpan(FrameCodec.HeaderSize + action.Length, length).ToArray();
            Assert.True(receiver.Verify(header, actionPart, payloadPart, length, frame.AsSpan(frameLength).ToArray()));
            Assert.Equal(payload, payloadPart);

            byte[] contiguous = (byte[])frame.Clone();
            Assert.True(receiver.VerifyContiguous(contiguous, 0, frameLength));
            Assert.Equal(plain, contiguous.AsSpan(0, frameLength).ToArray());

            for (int i = 0; i < frame.Length; i += Math.Max(1, frame.Length / 97))
            {
                byte[] bad = (byte[])frame.Clone();
                bad[i] ^= 0x20;
                Assert.False(receiver.VerifyContiguous(bad, 0, frameLength));
            }
        }
    }

#if NET
    [WindowsFact]
    public void Cng_and_the_net8_build_encrypt_and_agree_on_keys_alike()
    {
        byte[] k1 = Bytes(32, 7);
        byte[] k2 = Bytes(32, 8);
        using FrameMac cng = CngAesGcm.CreateCipher(k1, k2);
        using FrameMac managed = new GcmFrameCipher(k2, k1);
        byte[] action = FrameCodec.EncodeAction("prices");
        foreach (int length in new[] { 0, 1, 31, 4096, 300_000 })
        {
            byte[] payload = Bytes(length, length + 1);
            byte[] fromCng = FrameCodec.Encode(FrameKind.Event, FrameFlags.None, length + 1, 0, 0, action, payload, cng);
            Assert.True(managed.VerifyContiguous(fromCng, 0, fromCng.Length - FrameMac.TagSize));
            byte[] fromManaged = FrameCodec.Encode(FrameKind.Event, FrameFlags.None, length + 2, 0, 0, action, payload, managed);
            Assert.True(cng.VerifyContiguous(fromManaged, 0, fromManaged.Length - FrameMac.TagSize));
        }

        using KeyAgreement cngKey = CngAesGcm.CreateKeyAgreement();
        using KeyAgreement managedKey = new EcdhKeyAgreement();
        Assert.Equal(cngKey.DeriveSecret(managedKey.PublicKey), managedKey.DeriveSecret(cngKey.PublicKey));
    }
#endif

    [WindowsFact]
    public async Task Named_pipe_sessions_encrypt_on_every_build()
    {
        string name = "winipc-test-" + Guid.NewGuid().ToString("N");
        using IpcHost host = new IpcHostBuilder(name).UseNamedPipes().Configure(o => o.Security.Encryption = IpcEncryption.Required).Build();
        host.Requests.Handle("echo", IpcSerializers.Bytes, IpcSerializers.Bytes, (byte[] body, IpcRequestContext _) => body);
        await host.StartAsync();
        using IpcClient client = new IpcClientBuilder(name).UseNamedPipes().Configure(o => o.Security.Encryption = IpcEncryption.Required).Build();
        await client.ConnectAsync();
        foreach (int size in new[] { 10, 200_000 })
        {
            byte[] body = Bytes(size, size);
            IpcResult<byte[]> echoed = await client.Requests.SendAsync("echo", body, IpcSerializers.Bytes, IpcSerializers.Bytes);
            Assert.Equal(body, echoed.Value);
        }

        Assert.True(((IpcSession)client.Session!).Encrypted);
        Assert.True(((IpcSession)host.Sessions.Single()).Encrypted);
    }

    [WindowsFact]
    public async Task Named_pipe_sessions_use_pinned_host_keys_on_every_build()
    {
        // On .NET Framework this runs ECDSA through ECDsaCng and the key agreement through CNG.
        Assert.True(KeyAgreement.IsSupported);
        string name = "winipc-test-" + Guid.NewGuid().ToString("N");
        using IpcHostKey key = IpcHostKey.Create();
        using IpcHostKey other = IpcHostKey.Create();
        using IpcHost host = new IpcHostBuilder(name).UseNamedPipes().Configure(o => o.Security.Handshake = IpcHandshake.HostKey(key)).Build();
        host.Requests.Handle("echo", IpcSerializers.Bytes, IpcSerializers.Bytes, (byte[] body, IpcRequestContext _) => body);
        await host.StartAsync();

        using (IpcClient client = new IpcClientBuilder(name).UseNamedPipes().Configure(o => o.Security.Handshake = IpcHandshake.PinnedHostKeyFingerprints(key.Fingerprint)).Build())
        {
            await client.ConnectAsync();
            byte[] body = Bytes(1000, 3);
            Assert.Equal(body, (await client.Requests.SendAsync("echo", body, IpcSerializers.Bytes, IpcSerializers.Bytes)).Value);
        }

        using IpcClient wrongPin = new IpcClientBuilder(name).UseNamedPipes().Configure(o => o.Security.Handshake = IpcHandshake.PinnedHostKey(other.PublicKey)).Build();
        await Assert.ThrowsAsync<IpcHandshakeException>(() => wrongPin.ConnectAsync());
    }

    private static byte[] Bytes(int length, int seed)
    {
        var bytes = new byte[length];
        new Random(seed).NextBytes(bytes);
        return bytes;
    }
}
