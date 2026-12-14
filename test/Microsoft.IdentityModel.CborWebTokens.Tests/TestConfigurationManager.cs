// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.IdentityModel.Tokens;
using Microsoft.IdentityModel.CborWebTokens.Experimental;

namespace Microsoft.IdentityModel.CborWebTokens.Tests;

// Returns fixed metadata, counts reads and refresh requests, and can simulate a metadata retrieval failure.
internal sealed class TestConfigurationManager : BaseConfigurationManager
{
    private BaseConfiguration _configuration;

    public TestConfigurationManager(BaseConfiguration configuration) => _configuration = configuration;

    public BaseConfiguration? Refreshed { get; init; }

    public Exception? Failure { get; init; }

    public int GetCount { get; private set; }

    public int RefreshCount { get; private set; }

    public override Task<BaseConfiguration> GetBaseConfigurationAsync(CancellationToken cancel)
    {
        GetCount++;
        return Failure is null ? Task.FromResult(_configuration) : Task.FromException<BaseConfiguration>(Failure);
    }

    public override void RequestRefresh()
    {
        RefreshCount++;
        if (Refreshed is not null)
            _configuration = Refreshed;
    }
}
