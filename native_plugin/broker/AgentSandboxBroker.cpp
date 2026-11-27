#include "PipeEndpoint.hpp"

#include "SandboxPIIPCDefs.h"
#include "SandboxPIServerDefs.h"
#include "SandboxPISDKServerMacros.h"
#include "AgentCrossCalls.hpp"

// Adobe's SandboxPIServerMain.cpp supplies the only process entry point.
// The privileged process holds the pipe and the queue. It receives no
// filesystem path, executable, script, profile, or document bytes.
DEFINE_SERVER_CROSS_CALL_START(AgentExchangeWork, 4, 1)
    void Proc(const UINT& capabilities, const UINT& flags, const std::string& completed,
              const UINT& outcome, std::string& next) override {
        next.clear();
        if (completed.size() > 32 || outcome > static_cast<UINT>(agent::Status::pending)) {
            return;
        }
        try {
            static agent::PipeEndpoint endpoint(agent::protected_mode);
            next = endpoint.exchange(capabilities, flags | agent::protected_mode,
                                     completed, static_cast<agent::Status>(outcome));
        } catch (...) {
            next.clear();
        }
    }
DEFINE_CROSS_CALL_SERVER_END

DEFINE_CROSS_CALL_HANDLER_START(AcrobatAgentSandbox)
    ADD_MSG_HANDLER(AgentExchangeWork)
DEFINE_CROSS_CALL_HANDLER_END

DEFINE_START_SERVER_CALL(AcrobatAgentSandbox)
