//! Private stdin/stdout length-framed prepared evaluator. One immutable pin;
//! no network, reload, path or control commands inside a session.
use super::{check,decode,file,is_digest,strict,validate_normalization_catalog,Bundle,Input,PreparedBundle,Res,MAX_FILE};
use serde_json::json;
use std::io::{self,BufReader,BufWriter,Read,Write};

/// Bound the encoded response even when many individually valid events
/// have large lineage. Avoid accumulating a second unbounded Value array.
struct Body(Vec<u8>);
impl Body {
    fn new() -> Self { Self(Vec::new()) }
}
impl Write for Body {
    fn write(&mut self, data:&[u8])->io::Result<usize>{
        if self.0.len().checked_add(data.len()).is_none_or(|n| n as u64>MAX_FILE) {
            return Err(io::Error::other("stream.response_resource"));
        }
        self.0.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self)->io::Result<()> { Ok(()) }
}

fn evaluate_frame(prepared:&PreparedBundle<'_>,bytes:&[u8])->Res<Vec<u8>>{
    let inputs:Vec<Input>=decode(strict(bytes)?)?;
    check(inputs.len()<=256,"input.batch_limit")?;
    let mut body=Body::new();
    body.write_all(b"[").map_err(|_|"stream.response_resource")?;
    for (i,input) in inputs.iter().enumerate(){
        if i!=0 {body.write_all(b",").map_err(|_|"stream.response_resource")?;}
        let result=prepared.evaluate(input)?;
        serde_json::to_writer(&mut body,&result).map_err(|_|"stream.response_resource")?;
    }
    body.write_all(b"]").map_err(|_|"stream.response_resource")?;
    Ok(body.0)
}

fn header(reader:&mut impl Read)->Res<Option<usize>>{
    let mut bytes=[0u8;4];
    // EOF between complete requests is normal; EOF in a header is fatal.
    loop{
        match reader.read(&mut bytes[..1]){
            Ok(0)=>return Ok(None),
            Ok(1)=>break,
            Ok(_)=>unreachable!("one-byte read"),
            Err(e) if e.kind()==io::ErrorKind::Interrupted=>continue,
            Err(_)=>return Err("stream.frame_read"),
        }
    }
    reader.read_exact(&mut bytes[1..]).map_err(|_|"stream.header_truncated")?;
    let length=u32::from_be_bytes(bytes) as usize;
    check(length as u64<=MAX_FILE,"stream.frame_resource")?;
    Ok(Some(length))
}

fn write_frame(writer:&mut impl Write,body:&[u8])->Res<()>{
    check(body.len() as u64<=MAX_FILE,"stream.response_resource")?;
    let len=(body.len() as u32).to_be_bytes();
    writer.write_all(&len).and_then(|_|writer.write_all(body)).and_then(|_|writer.flush())
        .map_err(|_|"stream.response_write")
}

fn evaluate_stream(prepared:&PreparedBundle<'_>,reader:&mut impl Read,writer:&mut impl Write)->Res<()>{
    let mut request=Vec::new();
    while let Some(length)=header(reader)?{
        request.resize(length,0);
        reader.read_exact(&mut request).map_err(|_|"stream.body_truncated")?;
        // A complete, bounded frame is synchronized even if its JSON, batch
        // or evaluation is invalid. No partial success response is emitted.
        // Existing errors are closed static codes, never raw request material.
        let response=match evaluate_frame(prepared,&request){
            Ok(bytes)=>bytes,
            Err(code)=>serde_json::to_vec(&json!({"error":code})).map_err(|_|"stream.response_resource")?,
        };
        write_frame(writer,&response)?;
    }
    Ok(())
}

pub(super) fn cli()->Res<()>{
    validate_normalization_catalog()?;
    let args:Vec<String>=std::env::args_os().map(|s|s.into_string().map_err(|_|"cli.usage")).collect::<Res<_>>()?;
    check(args.len()==5&&args[1]=="evaluate-stream","cli.usage")?;
    check(is_digest(&args[3])&&is_digest(&args[4]),"stream.pin_invalid")?;
    let bundle=Bundle::load(file(&args[2])?)?;
    check(bundle.m.bundle_id==args[3]&&bundle.m.artifact_digest==args[4],"stream.pin_mismatch")?;
    let prepared=PreparedBundle::new(&bundle)?;
    let mut reader=BufReader::new(io::stdin().lock());
    let mut writer=BufWriter::new(io::stdout().lock());
    evaluate_stream(&prepared,&mut reader,&mut writer)
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn response_cap_never_writes_past_existing_wire_bound(){
        let mut b=Body(vec![0;(MAX_FILE-1) as usize]);
        assert!(b.write_all(b"12").is_err());
        assert_eq!(b.0.len() as u64,MAX_FILE-1);
        b.write_all(b"1").unwrap();
        assert_eq!(b.0.len() as u64,MAX_FILE);
        assert!(b.write_all(b"2").is_err());
    }
    #[test]
    fn header_limits_and_partial_eof(){
        assert_eq!(header(&mut &b""[..]),Ok(None));
        assert_eq!(header(&mut &b"\0\0"[..]),Err("stream.header_truncated"));
        assert_eq!(header(&mut &(MAX_FILE as u32).to_be_bytes()[..]),Ok(Some(MAX_FILE as usize)));
        assert_eq!(header(&mut &((MAX_FILE+1) as u32).to_be_bytes()[..]),Err("stream.frame_resource"));
    }
}
