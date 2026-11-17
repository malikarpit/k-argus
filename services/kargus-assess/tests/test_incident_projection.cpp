// D12/M1 native local-v1 projection regression and read-only signed-frame replay.
#include "kargus/assess/process_lineage.hpp"
#include "blake3.h"
#include <cassert>
#include <fstream>
#include <iostream>
#include <sstream>
#include <unordered_set>

using namespace kargus::assess;
namespace {
constexpr const char* boot = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
std::string key(const ProcessIdentity& p) {
    return "proc:v1:" + p.host_boot_uuid + ":" + p.cgroup_uuid + ":" +
        std::to_string(p.birth_boottime_ns) + ":" + std::to_string(p.host_pid) + ":" +
        std::to_string(p.mount_namespace_id);
}
ParsedProcessExec exec_event(uint32_t pid = 41, uint64_t birth = 100) {
    ParsedProcessExec e;
    e.event_id = "exec-" + std::to_string(pid); e.kernel_sequence = 1;
    e.host_boot_uuid = boot; e.cgroup_uuid = "7001"; e.birth_time_ns = birth;
    e.host_pid = pid; e.mnt_ns_id = 7; e.binary_path = "/bin/worker";
    e.event_time_ns = 200; e.observed_time_ns = 200;
    return e;
}
template <typename Event> Event observation(const ParsedProcessExec& e) {
    Event out;
    out.host_boot_uuid=e.host_boot_uuid;out.cgroup_uuid=e.cgroup_uuid;
    out.birth_time_ns=e.birth_time_ns;out.host_pid=e.host_pid;out.mnt_ns_id=e.mnt_ns_id;
    out.event_time_ns=210;out.observed_time_ns=210;
    return out;
}
void regressions() {
    CausalDagEngine graph;
    auto parent=exec_event(40,90), child=exec_event();
    const ProcessIdentity parent_id{boot,"7001",90,40,7}, child_id{boot,"7001",100,41,7};
    assert(project_observed_exec(graph,parent,250)==ExecProjectionStatus::kAdded);
    auto fork=observation<ParsedLifecycle>(parent);
    fork.event_id="fork";fork.lifecycle_subtype=KARGUS_LIFECYCLE_FORK;
    fork.event_time_ns=150;fork.has_child_anchor=true;
    fork.child_host_boot_uuid=boot;fork.child_cgroup_uuid="7001";
    fork.child_birth_time_ns=100;fork.child_host_pid=41;fork.child_mnt_ns_id=7;
    assert(graph.record_lifecycle(fork));
    child.parent_pid=40; // No complete exec parent anchor; signed FORK supplies it.
    assert(project_observed_exec(graph,child,250)==ExecProjectionStatus::kAdded);
    auto current=graph.get_current_exec(child_id);assert(current && current->process_entity_id==key(child_id));
    assert(graph.get_lineage_parent(key(child_id))==key(parent_id));
    auto file=observation<ParsedFileOpen>(child);
    file.event_id="file";file.file_path="/tmp/marker";file.device_id=1;file.inode=2;
    assert(graph.record_file_open(file));
    auto connect=observation<ParsedSocketConnect>(child);
    connect.event_id="connect";connect.family=2;connect.remote_ip="127.0.0.1";connect.remote_port=8000;
    assert(graph.record_socket_connect(connect));
    assert(graph.has_service_dependency(current->process_entity_id,"file:v1:1:2"));
    assert(graph.has_service_dependency(current->process_entity_id,"endpoint:net:127.0.0.1:8000"));
    assert(!graph.has_service_dependency(key(child_id),key(parent_id)));
    const auto nodes=graph.node_count(), edges=graph.edge_count();
    assert(!graph.add_edge(key(child_id),key(parent_id),1.0,EdgeType::Lineage));
    assert(graph.node_count()==nodes && graph.edge_count()==edges);
    child.event_id="reexec";child.observed_time_ns=220;child.binary_path="/bin/new-worker";
    assert(project_observed_exec(graph,child,250)==ExecProjectionStatus::kUpdated);
    assert(graph.node_count()==nodes && graph.edge_count()==edges);
    assert(graph.get_node(key(child_id))->binary_path==child.binary_path);
    assert(graph.get_service_dependencies(key(child_id)).size()==2);
    connect.event_id="unknown-endpoint";connect.is_zero_endpoint=true;
    connect.remote_ip.clear();connect.remote_port=0;
    assert(graph.record_socket_connect(connect));assert(graph.node_count()==nodes);
    auto reuse=exec_event(41,230);reuse.event_id="reused-pid";reuse.observed_time_ns=240;
    assert(project_observed_exec(graph,reuse,250)==ExecProjectionStatus::kAdded);
    const ProcessIdentity reused{boot,"7001",230,41,7};
    assert(graph.get_service_dependencies(key(reused)).empty());
    auto exit=observation<ParsedLifecycle>(child);
    exit.event_id="exit";exit.lifecycle_subtype=KARGUS_LIFECYCLE_EXIT;exit.event_time_ns=245;
    assert(graph.record_lifecycle(exit));
    assert(graph.get_node(key(child_id))->exit_time_ns==245);
    assert(graph.get_node(key(reused))->exit_time_ns==0);
    auto late=child;late.event_id="after-exit";late.observed_time_ns=246;
    assert(project_observed_exec(graph,late,250)==ExecProjectionStatus::kExited);

    // PID-only hints and different cgroup/namespace lifetimes never manufacture parentage.
    CausalDagEngine unknown;
    assert(project_observed_exec(unknown,parent,250)==ExecProjectionStatus::kAdded);
    assert(project_observed_exec(unknown,child,250)==ExecProjectionStatus::kAdded);
    assert(!unknown.get_lineage_parent(key(child_id)));
    assert(unknown.get_node(key(child_id))->traversal_uncertainty);
    auto exact=exec_event(42,110);exact.event_id="complete-parent";exact.parent_pid=40;
    exact.has_parent_anchor=true;exact.parent_host_boot_uuid=boot;
    exact.parent_cgroup_uuid="7001";exact.parent_birth_time_ns=90;exact.parent_host_pid=40;exact.parent_mnt_ns_id=7;
    assert(project_observed_exec(unknown,exact,250)==ExecProjectionStatus::kAdded);
    const ProcessIdentity exact_id{boot,"7001",110,42,7};
    assert(unknown.get_lineage_parent(key(exact_id))==key(parent_id));
    auto other=exact;other.event_id="other-namespace";other.mnt_ns_id=8;
    other.parent_mnt_ns_id=9;
    assert(project_observed_exec(unknown,other,250)==ExecProjectionStatus::kAdded);
    const ProcessIdentity other_id{boot,"7001",110,42,8};
    assert(!unknown.get_lineage_parent(key(other_id)));
    auto conflict=child;conflict.event_id="conflicting-parent";conflict.has_parent_anchor=true;
    conflict.parent_host_boot_uuid=boot;conflict.parent_cgroup_uuid="7001";
    conflict.parent_birth_time_ns=110;conflict.parent_host_pid=42;conflict.parent_mnt_ns_id=7;conflict.parent_pid=42;
    const auto before_nodes=unknown.node_count(), before_edges=unknown.edge_count();
    assert(project_observed_exec(unknown,conflict,250)==ExecProjectionStatus::kInvalidCausality);
    assert(unknown.node_count()==before_nodes && unknown.edge_count()==before_edges);
    auto alternative=exec_event(39,80);alternative.event_id="alternative-parent";
    assert(project_observed_exec(graph,alternative,250)==ExecProjectionStatus::kAdded);
    auto fork_conflict=exec_event();fork_conflict.event_id="fork-conflict";fork_conflict.observed_time_ns=249;
    fork_conflict.has_parent_anchor=true;fork_conflict.parent_host_boot_uuid=boot;
    fork_conflict.parent_cgroup_uuid="7001";fork_conflict.parent_birth_time_ns=80;
    fork_conflict.parent_host_pid=39;fork_conflict.parent_pid=39;fork_conflict.parent_mnt_ns_id=7;
    assert(project_observed_exec(graph,fork_conflict,250)==ExecProjectionStatus::kConflict);
    CausalDagEngine forks;
    assert(project_observed_exec(forks,parent,250)==ExecProjectionStatus::kAdded);
    assert(project_observed_exec(forks,alternative,250)==ExecProjectionStatus::kAdded);
    assert(forks.record_lifecycle(fork));
    auto competing=observation<ParsedLifecycle>(alternative);
    competing.event_id="competing-fork";competing.lifecycle_subtype=KARGUS_LIFECYCLE_FORK;
    competing.event_time_ns=150;competing.has_child_anchor=true;
    competing.child_host_boot_uuid=boot;competing.child_cgroup_uuid="7001";
    competing.child_birth_time_ns=100;competing.child_host_pid=41;competing.child_mnt_ns_id=7;
    const auto fork_nodes=forks.node_count(), fork_edges=forks.edge_count();
    assert(!forks.record_lifecycle(competing));
    assert(forks.node_count()==fork_nodes && forks.edge_count()==fork_edges);
    assert(forks.get_lineage_parent(key(child_id))==key(parent_id));
    auto impossible=fork;impossible.event_id="future-child";impossible.child_birth_time_ns=151;
    assert(!forks.record_lifecycle(impossible));
    auto exited_parent=observation<ParsedLifecycle>(alternative);
    exited_parent.event_id="parent-exit";exited_parent.lifecycle_subtype=KARGUS_LIFECYCLE_EXIT;
    exited_parent.event_time_ns=95;
    assert(forks.record_lifecycle(exited_parent));
    auto after_parent_exit=exec_event(43,110);after_parent_exit.event_id="post-parent-exit-child";
    after_parent_exit.parent_pid=39;after_parent_exit.has_parent_anchor=true;
    after_parent_exit.parent_host_boot_uuid=boot;after_parent_exit.parent_cgroup_uuid="7001";
    after_parent_exit.parent_birth_time_ns=80;after_parent_exit.parent_host_pid=39;after_parent_exit.parent_mnt_ns_id=7;
    assert(project_observed_exec(forks,after_parent_exit,250)==ExecProjectionStatus::kInvalidCausality);
    CausalDagEngine full;
    auto initial=exec_event();
    assert(project_observed_exec(full,initial,250)==ExecProjectionStatus::kAdded);
    for(size_t i=1;i<CausalDagEngine::MAX_NODE_CAPACITY;++i)
        assert(full.add_node(DagNode("capacity-"+std::to_string(i),"capacity")));
    initial.event_id="at-capacity-reexec";initial.observed_time_ns=230;
    assert(project_observed_exec(full,initial,250)==ExecProjectionStatus::kUpdated);
    assert(full.node_count()==CausalDagEngine::MAX_NODE_CAPACITY);
    std::cout << "PASS local-v1 canonical exec/resource/lifecycle join, reexec, anchored lineage, uncertainty and PID reuse\n";
}
std::string json(const std::string& s) {
    std::string out="\"";static constexpr char hex[]="0123456789abcdef";
    for (unsigned char c:s) {
        if(c=='"'||c=='\\'){out+='\\';out+=static_cast<char>(c);}
        else if(c<0x20 || c>=0x7f){out+="\\u00";out+=hex[c>>4];out+=hex[c&15];}
        else out+=static_cast<char>(c);
    }
    return out+'"';
}
int replay(const char* public_path,const char* frames_path) {
    ProtoDecoder::TrustedEvidenceKeys keys;
    std::array<uint8_t,32> public_key{};
    std::ifstream pub(public_path,std::ios::binary);
    if(!pub.read(reinterpret_cast<char*>(public_key.data()),public_key.size()) || pub.peek()!=EOF) return 2;
    blake3_hasher hash;blake3_hasher_init(&hash);blake3_hasher_update(&hash,public_key.data(),public_key.size());
    std::array<uint8_t,32> digest{};blake3_hasher_finalize(&hash,digest.data(),digest.size());
    static constexpr char hex[]="0123456789abcdef";std::string signer;
    for(size_t i=0;i<16;++i){signer+=hex[digest[i]>>4];signer+=hex[digest[i]&15];}
    keys.emplace(signer,public_key);
    CausalDagEngine graph;std::unordered_set<std::string> ids;size_t count=0;
    size_t input_bytes=0, output_bytes=0;
    std::ifstream frames(frames_path,std::ios::binary);if(!frames)return 2;
    while(frames.peek()!=EOF) {
        std::array<uint8_t,4> header{};
        if(!frames.read(reinterpret_cast<char*>(header.data()),header.size()))return 2;
        const uint32_t size=uint32_t(header[0])|(uint32_t(header[1])<<8)|(uint32_t(header[2])<<16)|(uint32_t(header[3])<<24);
        if(size==0 || size>ProtoDecoder::MAX_FRAME_SIZE || count>=20000 ||
           size > 64*1024*1024-input_bytes)return 2;
        input_bytes+=size;
        std::vector<uint8_t> bytes(size);
        if(!frames.read(reinterpret_cast<char*>(bytes.data()),size))return 2;
        const auto verified=ProtoDecoder::parse_and_verify_evidence_object(bytes.data(),bytes.size(),keys);
        if(!verified)return 3;
        const auto& e=verified->get();bool accepted=false;std::string event_id,entity;
        auto bind=[&](const auto& event){
            event_id=event.event_id;
            entity=key({event.host_boot_uuid,event.cgroup_uuid,event.birth_time_ns,event.host_pid,event.mnt_ns_id});
            return ids.insert(event_id).second;
        };
        if(e.exec_payload){const auto& event=*e.exec_payload;if(!bind(event))return 3;
            const auto status=project_observed_exec(graph,event,event.observed_time_ns);
            accepted=status==ExecProjectionStatus::kAdded||status==ExecProjectionStatus::kUpdated;
        }else if(e.connect_payload){const auto& event=*e.connect_payload;if(!bind(event))return 3;accepted=graph.record_socket_connect(event);
        }else if(e.file_payload){const auto& event=*e.file_payload;if(!bind(event))return 3;accepted=graph.record_file_open(event);
        }else if(e.lifecycle_payload){const auto& event=*e.lifecycle_payload;if(!bind(event))return 3;accepted=graph.record_lifecycle(event);
        }else if(e.mmap_payload){const auto& event=*e.mmap_payload;if(!bind(event))return 3;accepted=graph.record_mmap(event);}
        if(!accepted)return 4;
        ++count;
        std::ostringstream row;
        row<<"{\"event_id\":"<<json(event_id)<<",\"process\":"<<json(entity)
                 <<",\"dependencies\":[";
        bool first=true;for(const auto& dependency:graph.get_service_dependencies(entity)){
            if(!first)row<<',';
            first=false;
            row<<json(dependency);
        }
        const auto parent=graph.get_lineage_parent(entity);
        row<<"],\"parent\":"<<(parent?json(*parent):"null")<<"}\n";
        const auto serialized=row.str();
        if(serialized.size()>32*1024*1024-output_bytes)return 2;
        output_bytes+=serialized.size();std::cout<<serialized;
    }
    if(!count)return 2;
    std::cerr<<"PASS signed retained-frame projection records="<<count<<" nodes="<<graph.node_count()<<" edges="<<graph.edge_count()
             <<" scope=offline_original_signatures_not_live_admission\n";
    return 0;
}
}
int main(int argc,char** argv) {
    if(argc==4 && std::string(argv[1])=="--replay")return replay(argv[2],argv[3]);
    if(argc!=1)return 2;
    regressions();return 0;
}
