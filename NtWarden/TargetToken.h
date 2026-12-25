#pragma once
#include "RemoteClient.h"
#include <cstdint>

// Capture intent and epoch together even while Connect/Disconnect is in flight.
struct TargetToken {
    uint64_t Generation{};
    bool Remote{};
    static TargetToken Capture() {
        for (;;) {
            auto before = RemoteClient::GetSessionGeneration();
            auto remote = RemoteClient::IsRemoteMode();
            if (before == RemoteClient::GetSessionGeneration()) return { before, remote };
        }
    }
    bool IsCurrent() const { return Generation != 0 && Generation == RemoteClient::GetSessionGeneration(); }
};

template<typename T> struct TargetResult {
    TargetToken Target;
    T Value{};
    bool Succeeded{};
    bool CanPublish() const { return Succeeded && Target.IsCurrent(); }
};
