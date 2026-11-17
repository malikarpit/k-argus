#define KARGUS_D12_DECLARED_TOPOLOGY_PROBE_NO_MAIN
#include "../tools/d12_declared_topology_probe.cpp"
#include <stdexcept>

namespace {
using namespace d12_declared_topology_probe;
using kargus::assess::DagNode;
void require(bool value, const char* reason) { if (!value) throw std::runtime_error(reason); }
const std::string fixture =
    "KARGUS_D12_TOPOLOGY 1\nmodel d12-minimum-topology-v1\n"
    "process-role child-worker child\nservice sink-service service:d12:sink-service\n"
    "service-endpoint sink-service expected-endpoint\nfreshness-window-ns 5000000000\n"
    "topology-weight 1.0\ndependency child-worker sink-service SERIAL_CHAIN\n";
Model parse(const std::string& input) {
    Model model;std::string code;
    require(parse_model(std::span(reinterpret_cast<const std::uint8_t*>(input.data()),input.size()),model,code),"model parse");
    return model;
}
void invalid(const std::string& input) {
    Model model;std::string code;
    require(!parse_model(std::span(reinterpret_cast<const std::uint8_t*>(input.data()),input.size()),model,code),"invalid model accepted");
}
Expected populate(CausalDagEngine& graph) {
    Expected expected{1000,"","","/tmp/d12-marker","endpoint:net:127.0.0.1:8000"};
    DagNode parent,child;
    parent.host_boot_uuid="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    parent.cgroup_uuid="7001";parent.birth_boottime_ns=100;parent.host_pid=40;parent.mnt_ns_id=7;
    parent.id=canonical_process_id(parent);parent.label="parent";
    child=parent;child.birth_boottime_ns=200;child.host_pid=41;child.id=canonical_process_id(child);
    child.label="child";child.parent_node_id=parent.id;child.parent_pid=40;
    expected.parent_process_id=parent.id;expected.child_process_id=child.id;
    require(graph.add_node(parent)&&graph.add_node(child),"process nodes");
    require(graph.add_node(DagNode("file:v1:1:2",expected.marker_path)),"marker node");
    require(graph.add_node(DagNode(expected.socket_endpoint,"loopback sink")),"endpoint node");
    require(graph.add_edge(parent.id,child.id,1.0,EdgeType::Lineage),"lineage");
    require(graph.add_edge(child.id,"file:v1:1:2",1.0,EdgeType::FileObservation),"file edge");
    require(graph.add_edge(child.id,expected.socket_endpoint,1.0,EdgeType::SocketObservation),"socket edge");
    return expected;
}
}
int main() {
    try {
        const auto model=parse(fixture);
        CausalDagEngine graph;const auto expected=populate(graph);
        ObservedProjection before;require(capture_observed_projection(graph,before),"capture observed before");
        d12_declared_topology_probe::Report report;
        require(apply_model(graph,expected,model,100,101,report),"configured topology");
        require(report.configured_edge_count==1&&report.observation_projection_unchanged,"topology result");
        const auto declared=graph.get_edges_by_type(EdgeType::ServiceDependence);
        require(declared.size()==1&&declared[0].source==expected.child_process_id&&declared[0].target==kSinkServiceId,"explicit role binding");
        ObservedProjection after;require(capture_observed_projection(graph,after)&&same_observed_projection(before,after),"observation metadata changed");
        // Changing a declaration changes the declared model, never observations.
        CausalDagEngine changed;const auto other=populate(changed);auto alternative=model;
        alternative.dependencies[0].type=ServiceDependencyType::PARALLEL_REDUNDANT;alternative.topology_weight=0.5;
        require(apply_model(changed,other,alternative,100,101,report),"changed declaration");
        require(changed.get_edges_by_type(EdgeType::ServiceDependence)[0].weight==0.5,"declared weight ignored");
        require(capture_observed_projection(changed,after)&&same_observed_projection(before,after),"changed declaration altered observations");
        CausalDagEngine absent;populate(absent);require(absent.get_edges_by_type(EdgeType::ServiceDependence).empty(),"missing declaration fabricated");
        for(const auto& times:{std::pair{100ULL,99ULL},std::pair{100ULL,5'000'000'101ULL},std::pair{0ULL,100ULL}}) {
            CausalDagEngine stale;const auto target=populate(stale);
            require(!apply_model(stale,target,model,times.first,times.second,report),"stale declaration accepted");
            require(stale.get_edges_by_type(EdgeType::ServiceDependence).empty(),"stale declaration mutated graph");
        }
        CausalDagEngine cyclic;const auto target=populate(cyclic);auto cycle=model;
        cycle.dependencies.push_back({"sink-service","child-worker",ServiceDependencyType::SERIAL_CHAIN});
        require(!apply_model(cyclic,target,cycle,100,101,report),"cyclic declaration accepted");
        require(capture_observed_projection(cyclic,after)&&same_observed_projection(before,after),"refused cycle changed observations");
        invalid("");invalid(fixture+"unknown value\n");invalid(fixture+"dependency child-worker sink-service SERIAL_CHAIN\n");
        for(const auto& replacements:std::vector<std::pair<std::string,std::string>>{
            {"KARGUS_D12_TOPOLOGY 1","KARGUS_D12_TOPOLOGY 2"},{"child-worker child","child-worker parent"},
            {"topology-weight 1.0","topology-weight nan"},{"topology-weight 1.0","topology-weight 0"},
            {"5000000000","0"},{"SERIAL_CHAIN","UNKNOWN"},{"expected-endpoint","inferred-endpoint"}}) {
            auto bad=fixture;const auto index=bad.find(replacements.first);require(index!=std::string::npos,"negative fixture token");
            bad.replace(index,replacements.first.size(),replacements.second);invalid(bad);
        }
        invalid(std::string(4097,'x'));invalid(fixture+std::string(1,'\0'));
        std::cout<<"PASS explicit topology only; changed/missing/stale/invalid/cyclic declarations do not alter observed graph; consequences UNKNOWN\n";
        return 0;
    } catch(const std::exception& error) {std::cerr<<error.what()<<'\n';return 1;}
}
