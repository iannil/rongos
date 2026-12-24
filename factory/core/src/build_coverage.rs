pub fn covered(build:&str,required:&[&str],results:&[(&str,&str,bool)]) -> bool {
    !build.is_empty() && !required.is_empty()
        && required.iter().all(|id| !id.is_empty() && results.contains(&(build,*id,true)))
        && !results.iter().any(|(b,_,ok)| *b==build && !ok)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn blueprint_build_coverage() {
        let r=[("b","a",true),("old","c",true)];
        assert!(covered("b",&["a"],&r));
        assert!(!covered("b",&["a","c"],&r));
        assert!(!covered("b",&[],&r));
        assert!(!covered("b",&["a"],&[("b","a",true),("b","a",false)]));
    }
}
