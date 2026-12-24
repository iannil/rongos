pub fn order(nodes:&[&str],edges:&[(&str,&str)]) -> Result<Vec<String>,&'static str> {
    let mut left:std::collections::BTreeSet<_>=nodes.iter().copied().collect();
    if left.is_empty() || left.len()!=nodes.len() || left.contains("") {return Err("nodes");}
    if edges.iter().any(|(a,b)| !left.contains(*a)||!left.contains(*b)) {return Err("missing");}
    let mut out=Vec::new();
    while !left.is_empty() {
        let x=left.iter().copied().find(|x| !edges.iter().any(|(a,b)|
            a==x && left.contains(*b))).ok_or("cycle")?;
        left.remove(x);
        out.push(x.to_owned());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn blueprint_lock_order() {
        assert_eq!(order(&["b","a"],&[("a","b")]).unwrap(),vec!["b","a"]);
        assert!(order(&["a"],&[("a","b")]).is_err());
        assert!(order(&["a","b"],&[("a","b"),("b","a")]).is_err());
        assert!(order(&["a","a"],&[]).is_err());
    }
}
