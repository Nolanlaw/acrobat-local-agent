#include "Protocol.hpp"

#include "SandboxPIIPCDefs.h"
#include "SandboxPIClientDefs.h"
#include "SandboxPISDKClientMacros.h"
#include "AgentCrossCalls.hpp"

DEFINE_CROSS_CALL_CLIENT(AgentExchangeWork, 4, 1);

bool StartSandboxPIPluginServer() {
    return false;
}

bool open_adobe_broker() {
    return sandboxpisdk::InitSandboxPIBrokerIPCChannel(agent::broker_basename);
}

bool exchange_adobe_broker(std::uint32_t capabilities, std::uint32_t flags,
                          const std::string& completed, agent::Status outcome, std::string& next) {
    bool replied = false;
    MAKE_CROSS_CALL_WITH_RETURN_VAL(AgentExchangeWork, replied)(
        capabilities, flags, completed, static_cast<UINT>(outcome), next);
    return replied;
}
