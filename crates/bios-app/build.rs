fn main() {
    println!("cargo:rerun-if-changed=stage1.ld");
    println!("cargo:rerun-if-changed=stage2.ld");
    println!("cargo:rerun-if-changed=kernel.ld");
}
