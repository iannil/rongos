pub fn supported(clauses:&[&str],digest:&str,now:u64,proof:&[(&str,&str,u64)]) -> bool {
    !clauses.is_empty() && !digest.is_empty() && clauses.iter().all(|id|
        !id.is_empty() && proof.iter().any(|(c,d,t)| c==id && *d==digest && *t>now))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn blueprint_clause_check() {
        let p=[("c1","v",101)];
        assert!(supported(&["c1"],"v",100,&p));
        assert!(!supported(&["c1","c2"],"v",100,&p));
        assert!(!supported(&["c1"],"w",100,&p));
        assert!(!supported(&["c1"],"v",101,&p));
    }
}
