#![no_main]
use libfuzzer_sys::fuzz_target;
use nexv_runner::Redactor;
use nexv_crypto::LockedBuffer;
use std::collections::BTreeMap;
use std::io::{Read,Result};

struct Chunks<'a>(&'a [u8],usize);
impl Read for Chunks<'_> {
    fn read(&mut self,out:&mut [u8])->Result<usize>{
        let n=out.len().min(self.1);
        self.0.read(&mut out[..n])
    }
}

fuzz_target!(|input: &[u8]| {
    if input.len()<3 || input.len()>32768 {return;}
    let width=usize::from(input[0])+1;
    let n=usize::from(input[1]).min(input.len()-3)+1;
    let (secret,rest)=input[2..].split_at(n);
    let values=BTreeMap::from([("X".to_owned(),LockedBuffer::copy(secret).unwrap())]);
    let redactor=Redactor::new(&values).unwrap();
    let mut data=rest.to_vec();
    data.extend_from_slice(secret);
    data.extend_from_slice(rest);
    let mut all=Vec::new();
    redactor.copy(&data[..],&mut all).unwrap();
    let mut parts=Vec::new();
    redactor.copy(Chunks(&data,width),&mut parts).unwrap();
    assert_eq!(parts,all);
    let mut isolated=Vec::new();
    redactor.copy(Chunks(secret,width),&mut isolated).unwrap();
    if secret.len() >= nexv_runner::MIN_REDACT_LEN {
        assert_eq!(isolated,b"<redacted:X>");
    } else {
        assert_eq!(isolated,secret);
    }
});
