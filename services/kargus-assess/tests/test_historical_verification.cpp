#include "kargus/assess/historical_verification.hpp"
#include "kargus/assess/receiving_checkpoint.hpp"
#include "blake3.h"
#include <cassert>
#include <algorithm>
#include <filesystem>
#include <iostream>
#include <vector>
#include <unistd.h>
using namespace kargus::assess;
namespace {
using Catalog = HistoricalVerificationCatalog;
struct Buffer { std::vector<uint8_t> bytes; size_t at{}; bool fail{}, throws{}; };
bool write(void* raw, std::span<const uint8_t> bytes) {
    auto& b = *static_cast<Buffer*>(raw);
    if (b.throws) throw 1;
    if (b.fail) return false;
    b.bytes.insert(b.bytes.end(), bytes.begin(), bytes.end()); return true;
}
bool read(void* raw, std::span<uint8_t> bytes) {
    auto& b = *static_cast<Buffer*>(raw);
    if (b.throws) throw 1;
    if (b.fail || b.at > b.bytes.size() || bytes.size() > b.bytes.size() - b.at) return false;
    std::copy_n(b.bytes.begin() + static_cast<ptrdiff_t>(b.at), bytes.size(), bytes.begin());
    b.at += bytes.size(); return true;
}
Catalog::Config config() { Catalog::Config c{}; c.boot[0] = 7; c.domain_capacity = 2; c.key_id_byte_capacity = 32; return c; }
bool produce(void* raw, ReceivingCheckpoint::Write cb, void* ctx) {
    return static_cast<Catalog*>(raw)->write_checkpoint(cb, ctx) == Catalog::Status::Ok;
}
bool consume(void* raw, ReceivingCheckpoint::Read cb, void* ctx) {
    auto* pair = static_cast<std::pair<Catalog*,uint64_t>*>(raw);
    return pair->first->restore_checkpoint(cb, ctx, pair->second, 1000) == Catalog::Status::Ok;
}
void rehash(Buffer& b) {
    std::array<uint8_t,32> digest{}; blake3_hasher h; blake3_hasher_init(&h);
    blake3_hasher_update(&h, b.bytes.data(), b.bytes.size()-32); blake3_hasher_finalize(&h,digest.data(),digest.size());
    std::copy(digest.begin(),digest.end(),b.bytes.end()-32);
}
}
int main() {
    Catalog::Digest key{}, changed{}, policy{}; key[0]=1; changed[0]=2; policy[0]=3;
    Catalog original(config());
    assert(original.remember("key-1",key,policy,100)==Catalog::Status::Ok);
    auto new_policy=policy;new_policy[0]=4;
    assert(original.remember("key-1",key,new_policy,101)==Catalog::Status::AlreadyKnown);
    assert(original.remember("key-1",changed,policy,102)==Catalog::Status::Conflict);
    Catalog::View view{};assert(original.find("key-1",view) && view.public_key==key && view.first_policy==policy && view.first_verified_boottime_ns==100);
    Catalog::Digest signer{};blake3_hasher signer_hash;blake3_hasher_init(&signer_hash);
    blake3_hasher_update(&signer_hash,"key-1",5);blake3_hasher_finalize(&signer_hash,signer.data(),signer.size());
    assert(original.find_signer(signer,view) && view.key_id=="key-1" && view.public_key==key);
    signer[0]^=1;assert(!original.find_signer(signer,view) && view.key_id.empty());
    assert(original.remember("key-2",changed,policy,103)==Catalog::Status::Ok);
    assert(original.remember("key-3",key,policy,104)==Catalog::Status::ResourceLimit);
    auto tight_config=config();tight_config.key_id_byte_capacity=5;
    Catalog tight(tight_config);
    assert(tight.remember("key-1",key,policy,100)==Catalog::Status::Ok);
    assert(tight.remember("x",key,policy,100)==Catalog::Status::ResourceLimit && tight.size()==1);
    assert(tight.remember("",key,policy,100)==Catalog::Status::Invalid);
    assert(tight.remember("key-1",key,policy,0)==Catalog::Status::Invalid);
    Catalog::View absent{};assert(!tight.find("absent",absent) && absent.key_id.empty());
    Buffer buffer;assert(original.write_checkpoint(write,&buffer)==Catalog::Status::Ok);
    assert(buffer.bytes.size()==original.checkpoint_bytes());
    Catalog restored(config());assert(restored.restore_checkpoint(read,&buffer,buffer.bytes.size(),200)==Catalog::Status::Ok);
    Buffer repeated=buffer;repeated.at=0;
    assert(restored.restore_checkpoint(read,&repeated,repeated.bytes.size(),200)==Catalog::Status::NotPristine);
    assert(restored.size()==2 && restored.find("key-1",view) && view.first_policy==policy);
    for(int test=0;test<10;++test){
        Catalog target(config());auto input=buffer;input.at=0;
        if(test==0)input.bytes.back()^=1;
        if(test==1)input.bytes.pop_back();
        if(test==2)input.fail=true;
        if(test==3)input.throws=true;
        if(test==4){input.bytes[8]=2;rehash(input);}
        if(test==5){std::fill_n(input.bytes.begin()+36,4,255);rehash(input);}
        if(test==6){std::copy_n(input.bytes.begin()+120,5,input.bytes.begin()+201);rehash(input);}
        if(test==7){std::fill_n(input.bytes.begin()+44,4,255);rehash(input);}
        if(test==8){input.bytes[32]^=1;rehash(input);}
        if(test==9){input.bytes.push_back(0);}
        assert(target.restore_checkpoint(read,&input,input.bytes.size(),200)!=Catalog::Status::Ok);
        assert(target.size()==0);
        auto control=buffer;control.at=0;
        assert(target.restore_checkpoint(read,&control,control.bytes.size(),200)==Catalog::Status::Ok);
    }
    auto future=buffer;future.at=0;Catalog clock(config());
    assert(clock.restore_checkpoint(read,&future,future.bytes.size(),99)==Catalog::Status::Corrupt && clock.size()==0);
    auto wrong=config();wrong.boot[0]^=1;Catalog wrong_boot(wrong);auto input=buffer;input.at=0;
    assert(wrong_boot.restore_checkpoint(read,&input,input.bytes.size(),200)==Catalog::Status::WrongBoot);
    Buffer refused;refused.fail=true;
    assert(original.write_checkpoint(write,&refused)==Catalog::Status::Corrupt);
    refused.fail=false;refused.throws=true;
    assert(original.write_checkpoint(write,&refused)==Catalog::Status::Corrupt);
    Buffer empty;Catalog empty_catalog(config());
    assert(empty_catalog.write_checkpoint(write,&empty)==Catalog::Status::Ok);
    Catalog empty_restored(config());
    assert(empty_restored.restore_checkpoint(read,&empty,empty.bytes.size(),200)==Catalog::Status::Ok && empty_restored.size()==0);
    auto pattern = std::filesystem::canonical(std::filesystem::temp_directory_path()).string() +
                   "/kargus-historical-catalog-XXXXXX";
    std::vector<char> mutable_pattern(pattern.begin(), pattern.end());
    mutable_pattern.push_back('\0');
    const auto* dir = ::mkdtemp(mutable_pattern.data());
    assert(dir);
    ReceivingCheckpoint::Config disk{std::string(dir)+"/catalog",config().boot,original.checkpoint_bytes()};
    ReceivingCheckpoint::Descriptor selected{};
    {ReceivingCheckpoint store(disk);assert(store.save(1,0,original.checkpoint_bytes(),produce,&original,{},selected)==ReceivingCheckpoint::Status::kOk);}
    {ReceivingCheckpoint store(disk);Catalog reopened(config());auto ctx=std::pair{&reopened,original.checkpoint_bytes()};
     assert(store.restore(selected,consume,&ctx)==ReceivingCheckpoint::Status::kOk);
     assert(reopened.size()==2 && reopened.find("key-1",view) && view.public_key==key);}
    std::filesystem::remove_all(dir);
    std::cout<<"historical verification catalog tests: PASS\n";
}
