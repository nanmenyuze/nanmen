fn main() {
    let p = std::env::args().nth(1).expect("path");
    let text = std::fs::read_to_string(p).unwrap();
    let r = nanmen_core::subscribe::parse_subscription(&text);
    let j: serde_json::Value = serde_json::from_str(&r.to_json()).unwrap();
    let nodes = j["nodes"].as_array().unwrap();
    println!("nodes_json={}", nodes.len());
    for n in nodes.iter() {
        let t = n["type"].as_str().unwrap_or("<no-type-key>");
        if t != "vmess" {
            println!(
                "key-set({}): {:?}",
                t,
                n.as_object().unwrap().keys().collect::<Vec<_>>()
            );
        }
    }
    println!("--- 第一个 anytls 全文 ---");
    for n in nodes.iter() {
        if n["type"].as_str() == Some("anytls") {
            let o = n.as_object().unwrap();
            let mut masked = o.clone();
            for k in ["password", "uuid"] {
                if masked.contains_key(k) {
                    masked[k] = "***".into();
                }
            }
            println!("{}", serde_json::Value::Object(masked));
            break;
        }
    }
}
