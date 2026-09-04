fn main() {
    println!("cargo:rerun-if-changed=../../proto/kargus/v1/mesh.proto");
    println!("cargo:rerun-if-changed=../../proto/kargus/v1/evidence.proto");

    prost_build::Config::new()
        .compile_protos(
            &["../../proto/kargus/v1/mesh.proto"],
            &["../../"],
        )
        .expect("Failed to compile mesh protobuf contracts");
}
