using System.Runtime.CompilerServices;

namespace WinIPC.Tests
{
    /// <summary>Runs once when the test assembly loads.</summary>
    internal static class TestAssemblySetup
    {
        /// <summary>
        /// On the netstandard2.0 build (.NET Framework), AES-GCM frame tags become available when a named-pipe transport
        /// is first created. Registering them up front keeps <see cref="Protocol.FrameMac.AesGcmSupported"/> the same for
        /// every test, whatever order tests run in, and runs the whole suite on CNG's AES-GCM there. Does nothing elsewhere.
        /// </summary>
        [ModuleInitializer]
        internal static void Initialize() => Windows.Security.CngAesGcm.Register();
    }
}

#if NETFRAMEWORK
namespace System.Runtime.CompilerServices
{
    /// <summary>The compiler needs this type to emit a module initializer; .NET Framework doesn't define it.</summary>
    [AttributeUsage(AttributeTargets.Method, Inherited = false)]
    internal sealed class ModuleInitializerAttribute : Attribute
    {
    }
}
#endif
