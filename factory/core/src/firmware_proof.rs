//! 固件证明：分开判定仿真与实板记录。
//!
//! 只校对「通过记录」与候选制品的关联；连接失败、固件不匹配或用例跳过一律传
//! `None`，失败细节留在单独试验记录里。本函数不读实验室、不产生副作用。

pub fn qualified(image:&str,board:&str,sim:Option<&str>,hil:Option<(&str,&str)>) -> bool {
    !image.is_empty() && !board.is_empty() && sim==Some(image) && hil==Some((board,image))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn blueprint_firmware_proof() {
        assert!(qualified("f","b",Some("f"),Some(("b","f"))));
        assert!(!qualified("f","b",Some("f"),None));
        assert!(!qualified("f","b",Some("g"),Some(("b","f"))));
        assert!(!qualified("f","b",Some("f"),Some(("c","f"))));
    }
}
