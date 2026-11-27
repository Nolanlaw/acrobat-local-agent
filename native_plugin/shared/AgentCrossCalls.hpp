#pragma once

#include "SandboxPISDKClientMacros.h"
#include "SandboxPISDKServerMacros.h"
#include <string>

// This channel exchanges readiness, terminal status and opaque UUIDs with the plugin.
DECLARE_CROSS_CALL_START
    CROSS_CALL_ID(AgentExchangeWork)
DECLARE_CROSS_CALL_END

DEFINE_IPC_MSG_CLIENT(AgentExchangeWork, 4) {
    INPUT_PARAM_UINT(1)
    INPUT_PARAM_UINT(2)
    INPUT_PARAM_STRING(3)
    INPUT_PARAM_UINT(4)
};

DEFINE_IPC_MSG_SERVER(AgentExchangeWork, 1) {
    OUTPUT_PARAM_STRING(1)
};
