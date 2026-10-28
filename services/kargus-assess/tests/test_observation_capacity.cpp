// REC-SINGLE-NODE-OBS-01: boundary outcomes and retained-state reclamation.
#include "kargus/assess/dag_engine.hpp"
#include <iostream>
#include <limits>
#include <string>
using namespace kargus::assess;
#define CHECK(x) do { if (!(x)) { std::cerr << "FAILED " #x << '\n'; return 1; } } while (false)
int main(int argc,char**argv) {
    CHECK(argc==2);
    const std::string mode=argv[1];
    CausalDagEngine dag;
    if (mode=="preflight") {
        ParsedFileOpen file;
        file.host_boot_uuid="boot";file.cgroup_uuid="3";file.birth_time_ns=10;
        file.host_pid=101;file.mnt_ns_id=1;file.device_id=1;file.inode=2;file.file_path="/owned";
        CHECK(dag.record_file_open(file));
        ParsedSocketConnect conn;
        conn.host_boot_uuid="boot";conn.cgroup_uuid="3";conn.birth_time_ns=10;
        conn.host_pid=101;conn.mnt_ns_id=1;conn.remote_ip="127.0.0.1";conn.remote_port=8080;
        CHECK(dag.record_socket_connect(conn));
        ParsedLifecycle fork;
        fork.host_boot_uuid="boot";fork.cgroup_uuid="3";fork.birth_time_ns=10;
        fork.host_pid=101;fork.mnt_ns_id=1;fork.lifecycle_subtype=KARGUS_LIFECYCLE_FORK;
        fork.has_child_anchor=true;fork.child_host_boot_uuid="boot";fork.child_cgroup_uuid="3";
        fork.child_birth_time_ns=11;fork.child_host_pid=102;fork.child_mnt_ns_id=1;fork.event_time_ns=12;
        CHECK(dag.record_lifecycle(fork));
        while(dag.node_count()<CausalDagEngine::MAX_NODE_CAPACITY-1) {
            CHECK(dag.add_node(DagNode{"fill:"+std::to_string(dag.node_count()),"fill"}));
        }
        const size_t before=dag.node_count(),edges=dag.edge_count();
        auto one_new=file;one_new.host_pid=202;
        auto two_new=one_new;two_new.inode=99;
        CHECK(dag.has_node_capacity_for(one_new));
        CHECK(!dag.has_node_capacity_for(two_new));
        CHECK(dag.has_node_capacity_for(file));
        CHECK(dag.has_node_capacity_for(conn));
        CHECK(dag.has_node_capacity_for(fork));
        CHECK(dag.node_count()==before&&dag.edge_count()==edges);
        CHECK(dag.record_file_open(one_new));
        CHECK(dag.node_count()==CausalDagEngine::MAX_NODE_CAPACITY);
        CHECK(dag.has_node_capacity_for(file)&&dag.record_file_open(file));
        CHECK(dag.has_node_capacity_for(conn)&&dag.record_socket_connect(conn));
        CHECK(dag.has_node_capacity_for(fork)&&dag.record_lifecycle(fork));
        auto new_file=file;new_file.inode=100;
        auto new_socket=conn;new_socket.remote_port=9090;
        auto new_child=fork;new_child.child_host_pid=303;
        CHECK(!dag.has_node_capacity_for(new_file)&&!dag.record_file_open(new_file));
        CHECK(!dag.has_node_capacity_for(new_socket)&&!dag.record_socket_connect(new_socket));
        CHECK(!dag.has_node_capacity_for(new_child)&&!dag.record_lifecycle(new_child));
        CHECK(dag.last_observation_failure()==ObservationAdmissionFailure::ResourceLimit);
        CHECK(dag.node_count()==CausalDagEngine::MAX_NODE_CAPACITY);
        CHECK(dag.query_file_opens(std::nullopt,false).size()==3);
        CHECK(dag.query_socket_connects(std::nullopt,std::nullopt,true).size()==2);
        CHECK(dag.query_lifecycles(std::nullopt).size()==2);
    } else if (mode=="invalid-exit") {
        ParsedLifecycle exit;exit.host_boot_uuid="boot";exit.cgroup_uuid="3";exit.birth_time_ns=10;exit.host_pid=101;exit.mnt_ns_id=1;exit.lifecycle_subtype=KARGUS_LIFECYCLE_EXIT;exit.event_time_ns=9;
        CHECK(!dag.record_lifecycle(exit));CHECK(dag.last_observation_failure()==ObservationAdmissionFailure::InvalidCausality);CHECK(dag.node_count()==0);
    } else if (mode=="lifetime") {
        DagNode revision{"proc:v1:boot:3:10:101:1:7:owned-event","exec",StateRisk::Clean,10,0,101,501,"/owned",false,false,0,"","boot","3",1};
        CHECK(dag.add_node(revision));
        DagNode reused=revision;reused.id="other-lifetime";reused.birth_boottime_ns=11;CHECK(dag.add_node(reused));
        ParsedLifecycle exit;exit.host_boot_uuid="boot";exit.cgroup_uuid="3";exit.birth_time_ns=10;exit.host_pid=101;exit.mnt_ns_id=1;exit.lifecycle_subtype=KARGUS_LIFECYCLE_EXIT;exit.event_time_ns=20;
        CHECK(dag.record_lifecycle(exit));
        CHECK(dag.get_node(revision.id)->exit_time_ns==20);
        CHECK(dag.get_node(reused.id)->exit_time_ns==0);
    } else if (mode=="overflow") {
        DagNode n{"recent","recent",StateRisk::Clean,1,std::numeric_limits<uint64_t>::max()-5};
        CHECK(dag.add_node(n));
        CHECK(dag.prune_expired_nodes(std::numeric_limits<uint64_t>::max()-1,60)==0);
    } else if (mode=="history") {
        ParsedSocketConnect conn; conn.host_boot_uuid="boot";conn.cgroup_uuid="3";conn.birth_time_ns=10;conn.host_pid=101;conn.mnt_ns_id=1;conn.is_zero_endpoint=true;
        CHECK(dag.record_socket_connect(conn));
        ParsedLifecycle exit;exit.host_boot_uuid="boot";exit.cgroup_uuid="3";exit.birth_time_ns=10;exit.host_pid=101;exit.mnt_ns_id=1;exit.lifecycle_subtype=KARGUS_LIFECYCLE_EXIT;exit.event_time_ns=20;
        CHECK(dag.record_lifecycle(exit));
        CHECK(dag.prune_expired_nodes(CausalDagEngine::RETENTION_WINDOW_NS+21,CausalDagEngine::RETENTION_WINDOW_NS)==1);
        CHECK(dag.get_socket_connects("proc:v1:boot:3:10:101:1").empty());
        CHECK(dag.get_lifecycles("proc:v1:boot:3:10:101:1").empty());
    } else {
        for(size_t i=0;i<CausalDagEngine::MAX_NODE_CAPACITY;i++)CHECK(dag.add_node({"occupied-"+std::to_string(i),"active"}));
        if(mode=="file") { ParsedFileOpen f;f.host_boot_uuid="boot";f.cgroup_uuid="3";f.birth_time_ns=10;f.host_pid=101;f.mnt_ns_id=1;f.file_path="/owned"; CHECK(!dag.record_file_open(f));CHECK(dag.last_observation_failure()==ObservationAdmissionFailure::ResourceLimit);CHECK(dag.query_file_opens(std::nullopt,false).empty()); }
        else if(mode=="socket") { ParsedSocketConnect c;c.host_boot_uuid="boot";c.cgroup_uuid="3";c.birth_time_ns=10;c.host_pid=101;c.mnt_ns_id=1;c.is_zero_endpoint=true; CHECK(!dag.record_socket_connect(c));CHECK(dag.last_observation_failure()==ObservationAdmissionFailure::ResourceLimit);CHECK(dag.query_socket_connects(std::nullopt,std::nullopt,true).empty()); }
        else if(mode=="lifecycle") { ParsedLifecycle l;l.host_boot_uuid="boot";l.cgroup_uuid="3";l.birth_time_ns=10;l.host_pid=101;l.mnt_ns_id=1;l.lifecycle_subtype=KARGUS_LIFECYCLE_EXIT;l.event_time_ns=20;CHECK(!dag.record_lifecycle(l));CHECK(dag.last_observation_failure()==ObservationAdmissionFailure::ResourceLimit);CHECK(dag.query_lifecycles(std::nullopt).empty()); }
        else CHECK(false);
        CHECK(dag.node_count()==CausalDagEngine::MAX_NODE_CAPACITY);
    }
    std::cout << "PASS " << mode << '\n';return 0;
}
