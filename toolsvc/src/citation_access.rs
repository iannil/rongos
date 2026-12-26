pub fn visible(id:&str,indexed:u64,current:Option<u64>,readable:&[&str]) -> bool {
    !id.is_empty() && indexed>0 && current==Some(indexed) && readable.contains(&id)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn blueprint_citation_access() {
        assert!(visible("d",3,Some(3),&["d"]));
        assert!(!visible("d",3,Some(3),&[]));
        assert!(!visible("d",3,None,&["d"]));
        assert!(!visible("d",3,Some(4),&["d"]));
    }
}
