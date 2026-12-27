fn main() {
    println!("cargo::rustc-check-cfg=cfg(tls)");

    #[cfg(any(feature = "tls-native-tls", feature = "tls-rustls"))]
    println!("cargo::rustc-cfg=tls");
}
