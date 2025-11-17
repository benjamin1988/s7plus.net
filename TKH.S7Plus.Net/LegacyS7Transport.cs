using HarpoS7.PublicKeys.Exceptions;
using HarpoS7.PublicKeys.Impl;
using HarpoS7;
using HarpoS7.Auth;
using HarpoS7.Extensions;
using HarpoS7.PoC.Packets;
using HarpoS7.Utilities.Auth;
using HarpoS7.Utilities.Extensions;
using Microsoft.Extensions.Logging;
using Org.BouncyCastle.Asn1.Ocsp;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using TKH.S7Plus.Net.Constants;
using TKH.S7Plus.Net.Requests;
using TKH.S7Plus.Net.Responses;
using TKH.S7Plus.Net.S7Variables;
using GetVarSubStreamedRequest = TKH.S7Plus.Net.Requests.GetVarSubStreamedRequest;

namespace TKH.S7Plus.Net
{
    internal class LegacyS7Transport : IS7PlusTransport
    {

        private TcpClient _client;
        private CotpNetworkStream _stream;
        private CancellationTokenSource _cts;
        private Task _receiveTask;
        private TimeSpan _timeout = TimeSpan.FromSeconds(5);
        private UInt16 _sequenceNumber = 0;
        private UInt32 _integrityId = 0;
        private UInt32 _integrityIdSet = 0;
        private uint _sessionId = S7Ids.ObjectNullServerSession;
        private uint _sessionId2 = S7Ids.ObjectNullServerSession;
        private readonly object _lock = new object();

        private readonly ILogger _logger;
        private readonly ConcurrentDictionary<UInt64, Tuple<DateTime, TaskCompletionSource<byte[]>>> _requests;

        public LegacyS7Transport(ILogger logger)
        {

            _requests = new ConcurrentDictionary<UInt64, Tuple<DateTime, TaskCompletionSource<byte[]>>>();
            _logger = logger;
        }

        public void Dispose()
        {
            throw new NotImplementedException();
        }

        public bool IsConnected { get; private set; }
        public bool IsConnecting { get; private set; }
        public void SetTimeout(TimeSpan timeout)
        {
            //throw new NotImplementedException();
        }

        public async Task ConnectAsync(string host, int port, CancellationToken ct = default)
        {
            _client = new TcpClient();
            await _client.ConnectAsync(host, port, ct);
            _stream = new CotpNetworkStream(_client.GetStream());

            _cts = new CancellationTokenSource();

            int srcTsap = ((ushort)0x0600) & 0x0000FFFF;
            byte[] dstTsap = Encoding.ASCII.GetBytes("SIMATIC-ROOT-HMI");

            _logger.LogDebug("Sending COTP connection request...");
            await _stream.SendConnectionRequest(srcTsap, dstTsap, _timeout);

            _receiveTask = Task.Run(() => ReceiveLoop(_cts.Token));

            _logger.LogDebug("Initializing S7 session...");
            await InitializeS7Session();
            IsConnected = true;


        }

        private Task<byte[]> SendRawInternal(byte[] dataBytes)
        {
            lock (_lock)
            {

                _sequenceNumber++;
                if (_sequenceNumber == UInt16.MaxValue)
                    _sequenceNumber = 1;

            }

            return SendRawPacket(dataBytes, _sequenceNumber);

        }

        private Task<byte[]> SendInternal(IS7Request request)
        {
            lock (_lock)
            {

                _sequenceNumber++;
                if (_sequenceNumber == UInt16.MaxValue)
                    _sequenceNumber = 1;

                request.SequenceNumber = _sequenceNumber;
                request.SessionId = _sessionId;

                if (request.WithIntegrityId)
                    request.IntegrityId = GetNextIntegrityId(request.FunctionCode);

            }

            var buffer = new MemoryStream();
            request.Serialize(buffer);
            return SendS7Packet(buffer.ToArray(), _sequenceNumber, request.ProtocolVersion);
        }

        private async Task<byte[]> SendS7Packet(byte[] request, UInt16 sequenceNumber, byte protocolVersion)
        {
            var tcs = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
            _requests.TryAdd(sequenceNumber, new Tuple<DateTime, TaskCompletionSource<byte[]>>(DateTime.Now, tcs));

            int curSize;
            int sourcePos = 0;
            int sendLen;
            int negotiatedIsoPduSize = 1024;// TODO: Respect the negotiated TPDU size
            int bytesToSend = request.Length;

            // 4 Byte TPKT Header
            // 3 Byte ISO-Header
            // 5 Byte TLS Header + 17 Bytes addition from TLS
            // 4 Byte S7CommPlus Header
            // 4 Byte S7CommPlus Trailer (must fit into last PDU)
            int maxSize = negotiatedIsoPduSize - 4 - 3 - 5 - 17 - S7Client.S7_HEADER_SIZE - S7Client.S7_TRAILER_SIZE;
            byte[] packet = new byte[maxSize + S7Client.S7_HEADER_SIZE]; //max packet size is always MaxSize + PDU Header

            while (bytesToSend > 0)
            {
                if (bytesToSend > maxSize)
                {
                    curSize = maxSize;
                    bytesToSend -= maxSize;
                }
                else
                {
                    curSize = bytesToSend;
                    bytesToSend -= curSize;
                }
                // Header
                packet[0] = 0x72;
                packet[1] = protocolVersion;
                packet[2] = (byte)(curSize >> 8);
                packet[3] = (byte)(curSize & 0x00FF);
                // Data part
                Array.Copy(request, sourcePos, packet, S7Client.S7_HEADER_SIZE, curSize);
                sourcePos += curSize;
                sendLen = S7Client.S7_HEADER_SIZE + curSize;

                // Trailer only in last packet
                if (bytesToSend == 0)
                {
                    Array.Resize(ref packet, sendLen + S7Client.S7_TRAILER_SIZE); //resize only the last package to sendLen + TrailerLen
                    packet[sendLen] = 0x72;
                    sendLen++;
                    packet[sendLen] = protocolVersion;
                    sendLen++;
                    packet[sendLen] = 0;
                    sendLen++;
                    packet[sendLen] = 0;
                }

                await SendAsync(packet);
            }

            return await tcs.Task;
        }

        private async Task<byte[]> SendRawPacket(byte[] request, ulong sequenceNumber)
        {
            
            return await SendRawAsync(request);
        }


        private async Task InitializeS7Session()
        {
            CreateObjectRequest request = new CreateObjectRequest(ProtocolVersion.V1, false)
            {
                RequestValue = new S7VariableUDInt(0),
                RequestObject = new S7Object(S7Ids.GetNewRIDOnServer, S7Ids.ClassServerSession, S7Ids.None),
                SessionId = S7Ids.ObjectNullServerSession,
                RequestId = S7Ids.ObjectServerSessionContainer
            };

            request.RequestObject.Attributes.Add(S7Ids.ServerSessionClientRID, new S7VariableRID(S7Client.SESSION_CLIENT_RID));
            request.RequestObject.AddObject(new S7Object(S7Ids.GetNewRIDOnServer, S7Ids.ClassSubscriptions, S7Ids.None));

            MemoryStream writeBuffer = new MemoryStream();
            request.Serialize(writeBuffer);
            var response = await SendInternal(request);

            Stream buffer = new MemoryStream(response);
            CreateObjectResponse objResponse = CreateObjectResponse.Deserialize(buffer);

            if (objResponse.ObjectIds.Count < 2)
                throw new Exception("Failed to initialize S7 session");

            _sessionId = objResponse.ObjectIds[0];
            _sessionId2 = objResponse.ObjectIds[1];

            if (objResponse.Object == null)
                throw new Exception("Failed to initialize S7 session. Session object missing.");

            if (!objResponse.Object.Attributes.ContainsKey(S7Ids.ServerSessionVersion))
                throw new Exception("Failed to initialize S7 session. Session version missing.");

            if (!_stream.SslEnabled && !objResponse.Object.Attributes.ContainsKey(S7Ids.ObjectVariableTypeName))
                throw new System.Exception("No ssl old s7 version. fingerprint is necessary.");
            else
            {
                var fingerprintString = ((S7VariableWString)objResponse.Object.Attributes.Where(x => x.Key.Equals(S7Ids.ObjectVariableTypeName)).First()
                    .Value).Value;
                // get the matching public key from the KeyStore
                var store = new DefaultPublicKeyStore();
                var publicKey = new byte[store.GetPublicKeyLength(fingerprintString.ToString())];

                try
                {
                    store.ReadPublicKey(publicKey.AsSpan(), fingerprintString.ToString());
                }
                catch (UnknownPublicKeyException)
                {
                    Console.WriteLine("[-] Public key for this fingerprint was not found in the key store. " +
                                      "You need to find the appropriate key and add it to the key store.");
                    return;
                }

                var rawChallengeArrayOffset = fingerprintString.StartsWith("03:") ? 0x7D : 0x75;
                const int rawChallengeArrayLength = 20;

                // read the 20-long byte buffer (the challenge)
                var challenge = response.AsMemory(rawChallengeArrayOffset, rawChallengeArrayLength);

                var sessionKey = new byte[HarpoS7.Constants.SessionKeyLength];
                var keyBlob = new byte[fingerprintString.StartsWith("03:") ? CommonConstants.EncryptedBlobLengthPlcSim : CommonConstants.EncryptedBlobLengthRealPlc];

                Console.WriteLine("Doing the encryption...");

                var publicKeyFamily = fingerprintString.ToPublicKeyFamily();

                // auth locally
                LegacyAuthenticationScheme.Authenticate(
                    keyBlob.AsSpan(),
                    sessionKey.AsSpan(),
                    challenge.Span,
                    publicKey.AsSpan(),
                    publicKeyFamily
                );

                // construct metadata
                var pubKeyId = new byte[HarpoS7.Constants.KeyIdLength];
                var sessionKeyId = new byte[HarpoS7.Constants.KeyIdLength];

                publicKey.DeriveKeyId(pubKeyId);
                sessionKey.DeriveKeyId(sessionKeyId);


                var setMultiVarsRequest = new SetMultiVarsRequest(
                    pubKeyId,
                    sessionKeyId,
                    keyBlob.AsSpan(),
                    _sessionId
                );

                switch (publicKeyFamily)
                {
                    case EPublicKeyFamily.S71500:
                        response = await SendRawInternal(setMultiVarsRequest.WriteS71500(new MemoryStream()));
                        
                        break;

                    case EPublicKeyFamily.S71200:
                        setMultiVarsRequest.WriteS71200(new MemoryStream());
                        break;

                    case EPublicKeyFamily.PlcSim:
                        setMultiVarsRequest.WritePlcSim(new MemoryStream());
                        break;

                    default:
                        throw new Exception("setMultiVarsRequest: Unsupported public key family");
                }

                buffer = new MemoryStream(response);
                SetMultiVariablesResponse setupSessionResp1 = SetMultiVariablesResponse.Deserialize(buffer);
                if (setupSessionResp1.ErrorValues.Count > 0)
                    throw new Exception("Failed to initialize S7 session. Error setting session version.");

            }

            SetMultiVariablesRequest setupSessionReq = new SetMultiVariablesRequest(
                ProtocolVersion.V2, _sessionId, [S7Ids.ServerSessionVersion], [objResponse.Object.Attributes[S7Ids.ServerSessionVersion]]);
            setupSessionReq.WithIntegrityId = false;

            response = await SendInternal(setupSessionReq);

            buffer = new MemoryStream(response);
            SetMultiVariablesResponse setupSessionResp = SetMultiVariablesResponse.Deserialize(buffer);
            if (setupSessionResp.ErrorValues.Count > 0)
                throw new Exception("Failed to initialize S7 session. Error setting session version.");

            GetVarSubStreamedRequest getAccessLevel = new GetVarSubStreamedRequest(ProtocolVersion.V2, _sessionId, S7Ids.EffectiveProtectionLevel);

            response = await SendInternal(getAccessLevel);

            buffer = new MemoryStream(response);
            GetVarSubStreamedResponse getAccessLevelResp = GetVarSubStreamedResponse.Deserialize(buffer);

            if (getAccessLevelResp.Value is S7VariableUDInt accessLevel)
            {
                if (accessLevel.Value >= AccessLevel.NoAccess)
                    throw new Exception("Failed to initialize S7 session. Access level not sufficient.");

                _logger.LogDebug("Access level: {0}", accessLevel.Value);
            }
            else
            {
                throw new Exception("Failed to initialize S7 session. Access level not found.");
            }
        }

        public async Task<byte[]> SendRawAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
        {
            try
            {
                await _stream.NetworkStream.WriteAsync(buffer.ToArray());
                await _stream.NetworkStream.FlushAsync();

                int read;
                try
                {
                    for (int i = 0; i < TimeSpan.FromSeconds(1).TotalMilliseconds; i++)
                    {
                        if (_stream.NetworkStream.DataAvailable)
                        {
                            var readBuffer = new byte[1024];

                            read = await _stream.NetworkStream.ReadAsync(readBuffer);
                            return readBuffer;
                        }
                        else
                            await Task.Delay(1);
                    }


                    
                }
                catch (OperationCanceledException)
                {
                    Console.WriteLine("[-] No response after 3000 ms - authentication failed");
                    
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, ex.Message);
                
            }
            return Array.Empty<byte>();
        }


        public Task<bool> SendAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
        {
            try
            {
                _stream.SendPacket(buffer.ToArray());



                return Task.FromResult(true);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, ex.Message);
                return Task.FromResult(false);
            }
        }

        public Task<int> ReceiveAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            throw new NotImplementedException();
        }

        public Task<byte[]> Send(IS7Request request)
        {
            throw new NotImplementedException();
        }



        private UInt32 GetNextIntegrityId(ushort functioncode)
        {
            switch (functioncode)
            {
                case Functioncode.SetMultiVariables:
                case Functioncode.SetVariable:
                case Functioncode.SetVarSubStreamed:
                case Functioncode.DeleteObject:
                case Functioncode.CreateObject:
                    if (_integrityIdSet == UInt32.MaxValue)
                        _integrityIdSet = 0;
                    else
                        _integrityIdSet++;

                    return _integrityIdSet;
                default:
                    if (_integrityId == UInt32.MaxValue)
                        _integrityId = 0;
                    else
                        _integrityId++;

                    return _integrityId;
            }
        }

        private async Task ReceiveLoop(CancellationToken token)
        {
            try
            {
                long lastPacketPos = 0;
                long totalS7Size = 0;
                List<long> headerPositions = new List<long>();

                using (var memoryStream = new MemoryStream())
                {
                    while (!token.IsCancellationRequested)
                    {
                        if (!_client.Client.Connected)
                            throw new IOException("Connection reset.");

                        _stream.Update();

                        byte[] buffer = _stream.ReceivePacket();
                        if (buffer.Length == 0)
                        {
                            var itemsToRemove = new List<UInt64>();

                            foreach (var reqTask in _requests)
                            {
                                if (DateTime.Now - reqTask.Value.Item1 > _timeout)
                                {
                                    itemsToRemove.Add(reqTask.Key);
                                }
                            }

                            foreach (var key in itemsToRemove)
                            {
                                if (_requests.TryRemove(key, out var timoutTask))
                                    timoutTask.Item2.TrySetException(new TimeoutException("Request timed out."));
                            }

                            await Task.Delay(TimeSpan.FromMicroseconds(10), token);
                            continue;
                        }

                        memoryStream.Write(buffer, 0, buffer.Length);

                        if (memoryStream.Length < S7Client.S7_HEADER_SIZE)
                        {
                            continue;
                        }

                        memoryStream.Position = lastPacketPos;
                        headerPositions.Add(memoryStream.Position);
                        byte[] header = new byte[S7Client.S7_HEADER_SIZE];
                        memoryStream.Read(header, 0, S7Client.S7_HEADER_SIZE);

                        if (header[0] != 0x72)
                            throw new InvalidDataException("Invalid S7CommPlus header");

                        if (header[1] != ProtocolVersion.V1 && header[1] != ProtocolVersion.V2 && header[1] != ProtocolVersion.V3)
                            throw new InvalidDataException("Invalid protocol version");

                        UInt16 s7HeaderLength = (UInt16)((header[2] << 8) | header[3]);
                        totalS7Size += s7HeaderLength;
                        if (memoryStream.Length < totalS7Size + S7Client.S7_TRAILER_SIZE + (headerPositions.Count * S7Client.S7_HEADER_SIZE))
                        {
                            lastPacketPos = memoryStream.Length;
                            memoryStream.Position = memoryStream.Length; // Move to the end to append more data
                            continue;
                        }

                        byte[] fullPacket = new byte[totalS7Size];
                        int fullPacketPos = 0;
                        for (int i = 0; i < headerPositions.Count; i++)
                        {
                            memoryStream.Position = headerPositions[i] + S7Client.S7_HEADER_SIZE;
                            int lengthToRead = (i < headerPositions.Count - 1) ? (int)((headerPositions[i + 1] - headerPositions[i]) - S7Client.S7_HEADER_SIZE) :
                                (int)(totalS7Size - headerPositions[i]);
                            memoryStream.Read(fullPacket, fullPacketPos, lengthToRead);
                            fullPacketPos += lengthToRead;
                        }

                        // Remove the processed packet from the stream
                        memoryStream.SetLength(0);
                        memoryStream.Position = 0;
                        lastPacketPos = 0;
                        totalS7Size = 0;
                        headerPositions.Clear();

                        // Process the packet
                        S7ResponseBase s7Response = new S7ResponseBase();
                        s7Response.DeserializeBase(new MemoryStream(fullPacket));

                        if (_requests.TryRemove(s7Response.SequenceNumber, out var tcs))
                        {
                            tcs.Item2.SetResult(fullPacket);
                        }
                    }
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                if (IsConnected)
                {
                    _logger.LogError(ex, $"ReceiveLoop exception occurred attempting to reconnect...");
                    //_ = /*Reconnect*/();
                }
                else
                {
                    _logger.LogError(ex, "ReceiveLoop exception occurred.");
                }
            }
        }
    }
}
