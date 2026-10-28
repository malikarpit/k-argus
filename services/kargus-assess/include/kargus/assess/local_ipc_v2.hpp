// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
#pragma once
#include <array>
#include <algorithm>
#include <cstdint>
#include <optional>
namespace kargus::assess {
inline constexpr size_t local_receipt_bytes=88;
enum class LocalOutcome:uint8_t { Admitted=1,Rejected=2,Unknown=3,AlreadyCommitted=4 };
enum class LocalReason:uint8_t { None=0,Invalid=1,Expired=2,Replayed=3,Unauthenticated=4,ResourceLimit=5,InvalidCausality=6,Unavailable=7,Conflict=8 };
struct LocalReceipt {
    LocalOutcome outcome{LocalOutcome::Rejected};
    LocalReason reason{LocalReason::Invalid};
    uint64_t epoch{0},sequence{0};
    std::array<uint8_t,32> signer{},payload{};
    [[nodiscard]] std::array<uint8_t,local_receipt_bytes> encode()const {
        std::array<uint8_t,local_receipt_bytes> out{};
        out[0]='K';out[1]='A';out[2]='R';out[3]='2';
        out[4]=static_cast<uint8_t>(outcome);out[5]=static_cast<uint8_t>(reason);
        for(size_t i=0;i<8;i++){out[8+i]=static_cast<uint8_t>(epoch>>(56-i*8));out[16+i]=static_cast<uint8_t>(sequence>>(56-i*8));}
        std::copy(signer.begin(),signer.end(),out.begin()+24);std::copy(payload.begin(),payload.end(),out.begin()+56);return out;
    }
};
inline std::optional<uint16_t> local_v2_window(const std::array<uint8_t,8>& hello) {
    if(hello[0]!='K'||hello[1]!='A'||hello[2]!='R'||hello[3]!='G'||hello[4]!=0||hello[5]!=2)return std::nullopt;
    const auto window=static_cast<uint16_t>((uint16_t(hello[6])<<8)|hello[7]);
    if(window==0||window>64)return std::nullopt;
    return window;
}
} // namespace kargus::assess
