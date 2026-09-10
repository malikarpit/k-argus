fn main() {
    println!("cargo:rerun-if-changed=../../contracts/protobuf/kargus/v1/common.proto");
    println!("cargo:rerun-if-changed=../../contracts/protobuf/kargus/v1/proposal.proto");
    println!("cargo:rerun-if-changed=../../contracts/protobuf/kargus/v1/capability.proto");
    println!("cargo:rerun-if-changed=../../contracts/protobuf/kargus/v1/audit.proto");
    println!("cargo:rerun-if-changed=../../contracts/protobuf/kargus/v1/evidence.proto");
    println!("cargo:rerun-if-changed=../../contracts/protobuf/kargus/v1/failure.proto");
    println!("cargo:rerun-if-changed=../../contracts/protobuf/kargus/v1/experiment.proto");

    prost_build::Config::new()
        .compile_protos(
            &[
                "../../contracts/protobuf/kargus/v1/common.proto",
                "../../contracts/protobuf/kargus/v1/evidence.proto",
                "../../contracts/protobuf/kargus/v1/proposal.proto",
                "../../contracts/protobuf/kargus/v1/capability.proto",
                "../../contracts/protobuf/kargus/v1/audit.proto",
                "../../contracts/protobuf/kargus/v1/failure.proto",
                "../../contracts/protobuf/kargus/v1/experiment.proto",
            ],
            &["../../"],
        )
        .expect("Failed to compile kargus-common protobuf contracts");
}
