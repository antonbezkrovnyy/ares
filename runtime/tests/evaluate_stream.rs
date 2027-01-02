use serde_json::{json,Value};
use std::io::{Read,Write};
use std::path::{Path,PathBuf};
use std::process::{Child,Command,Stdio};

const LIMIT:usize=8*1024*1024;
fn binary()->&'static str{env!("CARGO_BIN_EXE_ares-runtime")}
fn fixtures(domain:&str,file:&str)->PathBuf{
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("schemas").join(domain).join("fixtures").join(file)
}
fn read_json(path:&Path)->Value{
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}
fn rows(name:&str)->Value{
    let examples=read_json(&fixtures("f05",&format!("{name}-examples.json")));
    Value::Array(examples.as_array().unwrap().iter().map(|x|json!({
        "raw":x["raw"],"scope":x["scope"],"source":x["source"],"observation_id":x["observation_id"]
    })).collect())
}
fn launch(bundle:&Path)->Child{
    let v=read_json(bundle);
    Command::new(binary()).arg("evaluate-stream").arg(bundle)
        .arg(v["manifest"]["bundle_id"].as_str().unwrap())
        .arg(v["manifest"]["artifact_digest"].as_str().unwrap())
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap()
}
fn request(child:&mut Child,body:&[u8])->Vec<u8>{
    let input=child.stdin.as_mut().unwrap();
    let header=(body.len() as u32).to_be_bytes();
    // Deliberately split prefix and body writes: a pipe is not packetized.
    input.write_all(&header[..1]).unwrap();input.write_all(&header[1..]).unwrap();
    for piece in body.chunks(if body.len()>1_000_000{4096}else{19}){input.write_all(piece).unwrap();}
    input.flush().unwrap();
    let output=child.stdout.as_mut().unwrap();
    let mut prefix=[0;4];output.read_exact(&mut prefix).unwrap();
    let len=u32::from_be_bytes(prefix) as usize;assert!(len<=LIMIT);
    let mut response=vec![0;len];output.read_exact(&mut response).unwrap();response
}
fn cold(bundle:&Path,body:&[u8])->Vec<u8>{
    let mut p=Command::new(binary()).arg("evaluate").arg(bundle)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    p.stdin.take().unwrap().write_all(body).unwrap();
    let out=p.wait_with_output().unwrap();
    assert!(out.status.success(),"{:?}",out.stderr);
    assert!(out.stderr.is_empty());
    assert_eq!(out.stdout.last(),Some(&b'\n'));
    out.stdout[..out.stdout.len()-1].to_vec()
}
fn finish(mut child:Child){
    drop(child.stdin.take());let result=child.wait_with_output().unwrap();
    assert!(result.status.success());assert!(result.stdout.is_empty());assert!(result.stderr.is_empty());
}

#[test]
fn actual_stream_bytes_match_cold_across_all_frozen_bundle_families(){
    for name in ["baseline","json","template","multimodule","graph"]{
        let bundle=fixtures("f07",&format!("{name}-bundle.json"));
        let values=rows(name);
        let all=serde_json::to_vec(&values).unwrap();
        let subset=serde_json::to_vec(&json!([values[0],values[1]])).unwrap();
        let mut p=launch(&bundle);
        for body in [&all[..],&subset[..],b"[]",&all[..]]{
            let expected=cold(&bundle,body);
            let actual=request(&mut p,body);
            assert_eq!(actual,expected,"{name}");
        }
        finish(p);
    }
}

#[test]
fn complete_invalid_frames_have_closed_errors_and_do_not_desynchronize(){
    let bundle=fixtures("f07","baseline-bundle.json");
    let good=serde_json::to_vec(&rows("baseline")).unwrap();
    let expected=cold(&bundle,&good);
    let mut p=launch(&bundle);
    let invalid=[
        (b"".as_slice(),"json.invalid"),
        (b"[{\"raw\":\"PRIVATE_ERROR_SENTINEL\",\"raw\":\"other\"}]".as_slice(),"json.invalid"),
        (b"[\"PRIVATE_ERROR_SENTINEL\",1.25]".as_slice(),"json.invalid"),
        (b"[\"PRIVATE_ERROR_SENTINEL\",9007199254740992]".as_slice(),"json.invalid"),
        (b"[{\"raw\":\"PRIVATE_ERROR_SENTINEL\"}]".as_slice(),"schema.invalid"),
        (b"[] []".as_slice(),"json.invalid"),
        (b"[\xff]".as_slice(),"json.invalid"),
    ];
    for (body,code) in invalid{
        let out=request(&mut p,body);
        assert_eq!(serde_json::from_slice::<Value>(&out).unwrap(),json!({"error":code}));
        assert!(!out.windows(b"PRIVATE_ERROR_SENTINEL".len()).any(|x|x==b"PRIVATE_ERROR_SENTINEL"));
        assert_eq!(request(&mut p,&good),expected);
    }
    let one=rows("baseline")[0].clone();
    let max_batch=serde_json::to_vec(&vec![one.clone();256]).unwrap();
    assert_eq!(request(&mut p,&max_batch),cold(&bundle,&max_batch));
    let oversized=serde_json::to_vec(&vec![one;257]).unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&request(&mut p,&oversized)).unwrap(),json!({"error":"input.batch_limit"}));
    let mut max_frame=vec![b' ';LIMIT];
    max_frame[..2].copy_from_slice(b"[]");
    assert_eq!(request(&mut p,&max_frame),b"[]");
    assert_eq!(request(&mut p,&good),expected);
    finish(p);
}

#[test]
fn oversized_and_truncated_frames_fail_closed_without_resynchronizing(){
    let bundle=fixtures("f07","baseline-bundle.json");
    for (bytes,code) in [
        (vec![0,0],"stream.header_truncated"),
        (((LIMIT+1) as u32).to_be_bytes().to_vec(),"stream.frame_resource"),
        (vec![0,0,0,10,b'[',b']'],"stream.body_truncated"),
    ]{
        let mut p=launch(&bundle);
        p.stdin.take().unwrap().write_all(&bytes).unwrap();
        let out=p.wait_with_output().unwrap();
        assert_eq!(out.status.code(),Some(2));
        assert!(out.stdout.is_empty());
        assert_eq!(String::from_utf8(out.stderr).unwrap(),format!("{code}\n"));
    }
}

#[test]
fn explicit_pin_is_checked_before_any_response(){
    let bundle=fixtures("f07","baseline-bundle.json");
    let v=read_json(&bundle);let zero="0".repeat(64);
    for (bid,digest) in [(&zero[..],v["manifest"]["artifact_digest"].as_str().unwrap()),
                        (v["manifest"]["bundle_id"].as_str().unwrap(),&zero[..])]{
        let out=Command::new(binary()).arg("evaluate-stream").arg(&bundle).arg(bid).arg(digest)
            .stdin(Stdio::null()).output().unwrap();
        assert_eq!(out.status.code(),Some(2));assert!(out.stdout.is_empty());assert_eq!(out.stderr,b"stream.pin_mismatch\n");
    }
}

#[test]
fn replacing_bundle_file_cannot_change_existing_prepared_process(){
    let original=fixtures("f07","baseline-bundle.json");
    let other=fixtures("f07","graph-bundle.json");
    let suffix=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let dir=std::env::temp_dir().join(format!("ares-evaluate-stream-test-{}-{suffix}",std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let copy=dir.join("bundle.json");
    std::fs::copy(&original,&copy).unwrap();
    let body=serde_json::to_vec(&rows("baseline")).unwrap();
    let expected=cold(&original,&body);
    let mut p=launch(&copy);
    assert_eq!(request(&mut p,&body),expected);
    std::fs::copy(&other,&copy).unwrap();
    assert_eq!(request(&mut p,&body),expected);
    finish(p);
    let old=read_json(&original);
    let out=Command::new(binary()).arg("evaluate-stream").arg(&copy)
        .arg(old["manifest"]["bundle_id"].as_str().unwrap())
        .arg(old["manifest"]["artifact_digest"].as_str().unwrap())
        .stdin(Stdio::null()).output().unwrap();
    assert_eq!(out.status.code(),Some(2));
    assert_eq!(out.stderr,b"stream.pin_mismatch\n");
    std::fs::remove_file(copy).unwrap();
    std::fs::remove_dir(dir).unwrap();
}
