pub fn ratio(n:Option<u64>,d:Option<u64>,fresh:bool)->Option<f64> {
    let (n,d)=(n?,d?);
    if !fresh || d==0 {return None;}
    Some(n as f64 / d as f64)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn blueprint_ratio() {
        assert_eq!(ratio(Some(0),Some(2),true),Some(0.0));
        assert_eq!(ratio(None,Some(2),true),None);
        assert_eq!(ratio(Some(1),Some(0),true),None);
        assert_eq!(ratio(Some(1),Some(2),false),None);
    }
}
