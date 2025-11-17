using System;
using System.Threading;
using System.Threading.Tasks;
using TKH.S7Plus.Net.Requests;

namespace TKH.S7Plus.Net
{
    public interface IS7PlusTransport : IDisposable
    {
        bool IsConnected { get; }
        bool IsConnecting { get; }


        void SetTimeout(TimeSpan timeout);

        Task ConnectAsync(string host, int port, CancellationToken ct = default);
        Task<bool> SendAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default);
        Task<int> ReceiveAsync(Memory<byte> buffer, CancellationToken ct = default);
        Task<byte[]> Send(IS7Request request);
    }
}