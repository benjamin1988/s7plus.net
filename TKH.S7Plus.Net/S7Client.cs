#region License
/******************************************************************************
 * S7Plus.Net
 * 
 * Copyright (C) 2024 TKH Software GmbH, www.tkh-software.com
 *
 * This file is part of the S7Plus.Net project, which is based on the
 * S7CommPlusDriver project by Thomas Wiens
 * (https://github.com/thomas-v2/S7CommPlusDriver).
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 3 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU Lesser General Public License for more details.
 /****************************************************************************/
#endregion

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using TKH.S7Plus.Net.Constants;
using TKH.S7Plus.Net.Requests;
using TKH.S7Plus.Net.Responses;
using TKH.S7Plus.Net.S7Variables;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace TKH.S7Plus.Net
{
    public class S7Client : IDisposable
    {
        public const UInt32 SESSION_CLIENT_RID = 0x80c3c901;
        public const int S7_HEADER_SIZE = 4;
        public const int S7_TRAILER_SIZE = 4;

        private IS7PlusTransport? _transport;

        private string _host;
        private int _port;
        private readonly object _lock = new object();
        private bool _rawS7Plus = true;
        
        private readonly ILogger _logger;

        public S7Client(ILogger? logger = null)
        {
            _logger = logger ?? new NullLogger<S7Client>();
        }

        public void SetTimeout(TimeSpan timeout)
        {
            _transport.SetTimeout(timeout);
        }

        public bool IsConnected =>  _transport.IsConnected;
        public bool IsConnecting => _transport.IsConnecting;

        public void EnableAutoReconnect(bool enable, uint maxAttempts = 0, TimeSpan delay = default)
        {
            //_autoReconnect = enable;
            //_maxReconnectAttempts = maxAttempts == 0 ? uint.MaxValue : maxAttempts;
            //_reconnectDelay = delay;
        }

        public async Task Connect(string host, int port)
        {
            if (_transport?.IsConnected ?? false)
                throw new InvalidOperationException("Already connected.");

            if (_transport?.IsConnecting ?? false)
                throw new InvalidOperationException("Already connecting.");

            lock (_lock)
            {
                _host = host;
                _port = port;
            }

            await AttemptConnection();
        }

        private async Task AttemptConnection()
        {
            _logger.LogInformation($"Attempting to connect to {_host}:{_port}...");


            _transport = new LegacyS7Transport(_logger);
            try
            {
                await _transport.ConnectAsync(_host, _port);
            }
            catch (Exception ex)
            {
                _logger.LogError($"Connection to {_host}:{_port} failed: {ex.Message}");
                _rawS7Plus = false;
            }

            try
            {

            }
            catch (Exception e)
            {
                Console.WriteLine(e);
                throw;
            }
        }

        private void CleanupResources()
        {
            _transport.Dispose();
        }

        public void Disconnect()
        {
            CleanupResources();
        }

        public Task<byte[]> Send(IS7Request request)
        {
            if (!_transport.IsConnected)
                throw new InvalidOperationException("Not connected.");

            return _transport.Send(request);
        }

        public void Dispose()
        {
            CleanupResources();
        }
    }
}
