//! Local QR import. The camera is opened only while the scanner is on.
//! A decoded payload is previewed; nothing here connects the VPN.
const MAX_IMAGE: u64 = 12 * 1024 * 1024;
const MAX_TEXT: usize = rtrust_profile::MAX_INPUT;

#[derive(Clone)]
pub(super) struct Frame {
    pub(super) preview: iced::widget::image::Handle,
    pub(super) text: Option<String>,
}

pub(super) fn enrollment(raw: &str) -> Option<(String, String)> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Invitation {
        kind: String,
        version: u64,
        origin: String,
        code: String,
        expires_at: u64,
    }
    if !raw.trim_start().starts_with('{') || raw.len() > 4096 {
        return None;
    }
    let invitation: Invitation = serde_json::from_str(raw).ok()?;
    if invitation.kind != "rtrust_enrollment"
        || invitation.version != 1
        || invitation.code.is_empty()
    {
        return None;
    }
    let origin = url::Url::parse(&invitation.origin).ok()?;
    if origin.scheme() != "https" || origin.host_str().is_none() {
        return None;
    }
    let _ = invitation.expires_at;
    Some((origin.origin().ascii_serialization(), invitation.code))
}

pub(super) fn from_file(path: std::path::PathBuf) -> Result<String, String> {
    let meta =
        std::fs::metadata(&path).map_err(|_| "Не удалось прочитать изображение".to_owned())?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_IMAGE {
        return Err("Выберите изображение QR не больше 12 МБ".into());
    }
    let mut hints = hints();
    let text = rxing::helpers::detect_in_file_with_hints(
        path.to_str().ok_or("Путь к изображению не UTF-8")?,
        Some(rxing::BarcodeFormat::QR_CODE),
        &mut hints,
    )
    .map_err(|_| "В файле нет одного QR-кода".to_owned())?;
    payload(text.getText())
}

fn hints() -> rxing::DecodeHints {
    rxing::DecodeHints {
        PossibleFormats: Some([rxing::BarcodeFormat::QR_CODE].into()),
        TryHarder: Some(true),
        AlsoInverted: Some(true),
        ..rxing::DecodeHints::default()
    }
}

fn payload(text: &str) -> Result<String, String> {
    if text.is_empty() || text.len() > MAX_TEXT {
        return Err("QR-код пустой или слишком большой".into());
    }
    Ok(text.to_owned())
}

#[cfg(target_os = "linux")]
fn decode_luma(luma: &[u8], width: u32, height: u32) -> Option<String> {
    if width == 0 || height == 0 || luma.len() != width as usize * height as usize {
        return None;
    }
    let mut hints = hints();
    let found = rxing::helpers::detect_multiple_in_luma_with_hints(
        luma.to_vec(),
        width,
        height,
        &mut hints,
    )
    .ok()?;
    if found.len() != 1 {
        return None;
    }
    payload(found[0].getText()).ok()
}

#[cfg(target_os = "linux")]
mod camera {
    use super::*;
    use v4l::buffer::Type;
    use v4l::io::traits::CaptureStream;
    use v4l::video::Capture;
    use v4l::{Device, FourCC};

    enum Job {
        Stop,
    }
    static JOBS: std::sync::Mutex<Option<std::sync::mpsc::Sender<Job>>> =
        std::sync::Mutex::new(None);
    struct Latest {
        preview: Option<iced::widget::image::Handle>,
        text: Option<String>,
        error: Option<String>,
    }
    static LATEST: std::sync::Mutex<Latest> = std::sync::Mutex::new(Latest {
        preview: None,
        text: None,
        error: None,
    });

    fn yuv_pixel(y: u8, u: u8, v: u8) -> [u8; 3] {
        let c = y as i32 - 16;
        let d = u as i32 - 128;
        let e = v as i32 - 128;
        let clamp = |n: i32| n.clamp(0, 255) as u8;
        [
            clamp((298 * c + 409 * e + 128) >> 8),
            clamp((298 * c - 100 * d - 208 * e + 128) >> 8),
            clamp((298 * c + 516 * d + 128) >> 8),
        ]
    }
    fn yuyv_to_frame(src: &[u8], width: u32, height: u32) -> Result<Frame, String> {
        let pixels = (width as usize)
            .checked_mul(height as usize)
            .ok_or("Кадр камеры слишком большой")?;
        if width == 0
            || height == 0
            || !width.is_multiple_of(2)
            || src.len() < pixels * 2
            || pixels > 2_000_000
        {
            return Err("Кадр камеры слишком большой".into());
        }
        let step = ((width.max(height) / 640).max(1)) as usize;
        let mut rgba = Vec::with_capacity((pixels / step / step) * 4);
        for (i, pair) in src[..pixels * 2].as_chunks::<4>().0.iter().enumerate() {
            let [y0, u, y1, v] = [pair[0], pair[1], pair[2], pair[3]];
            for (offset, y) in [(0, y0), (1, y1)] {
                let x = i * 2 + offset;
                let row = x / width as usize;
                if x.is_multiple_of(step) && row.is_multiple_of(step) {
                    let [r, g, b] = yuv_pixel(y, u, v);
                    rgba.extend_from_slice(&[r, g, b, 255]);
                }
            }
        }
        let out_w = width as usize / step;
        let out_h = height as usize / step;
        if rgba.len() != out_w * out_h * 4 {
            return Err("Кадр камеры не разобран".into());
        }
        Ok(Frame {
            preview: iced::widget::image::Handle::from_rgba(out_w as u32, out_h as u32, rgba),
            text: None,
        })
    }
    fn yuyv_text(src: &[u8], width: u32, height: u32) -> Option<String> {
        let step = ((width.max(height) / 360).max(1)) as usize;
        let out_w = width as usize / step;
        let out_h = height as usize / step;
        let mut luma = Vec::with_capacity(out_w * out_h);
        for row in (0..height as usize).step_by(step) {
            for col in (0..width as usize).step_by(step) {
                luma.push(*src.get((row * width as usize + col) * 2)?);
            }
        }
        decode_luma(&luma, out_w as u32, out_h as u32)
    }
    fn mjpeg_to_frame(src: &[u8]) -> Result<Frame, String> {
        let image = image::load_from_memory(src).map_err(|_| "Кадр камеры не разобран")?;
        let rgb = image.to_rgb8();
        let (width, height) = rgb.dimensions();
        rgb_to_frame(rgb.as_raw(), width, height)
    }
    fn rgb_to_frame(src: &[u8], width: u32, height: u32) -> Result<Frame, String> {
        let pixels = width as usize * height as usize;
        if src.len() < pixels * 3 || pixels > 2_000_000 {
            return Err("Кадр камеры слишком большой".into());
        }
        let step = ((width.max(height) / 480).max(1)) as usize;
        let mut rgba = Vec::new();
        let mut luma = vec![0u8; pixels];
        for (i, pixel) in src[..pixels * 3].as_chunks::<3>().0.iter().enumerate() {
            let [r, g, b] = [pixel[0], pixel[1], pixel[2]];
            luma[i] = ((r as u16 * 30 + g as u16 * 59 + b as u16 * 11) / 100) as u8;
            let x = i % width as usize;
            let y = i / width as usize;
            if x.is_multiple_of(step) && y.is_multiple_of(step) {
                rgba.extend_from_slice(&[r, g, b, 255]);
            }
        }
        Ok(Frame {
            preview: iced::widget::image::Handle::from_rgba(
                (width as usize / step) as u32,
                (height as usize / step) as u32,
                rgba,
            ),
            text: decode_luma(&luma, width, height),
        })
    }
    fn decode(bytes: &[u8], fourcc: FourCC, width: u32, height: u32) -> Result<Frame, String> {
        match &fourcc.repr {
            b"YUYV" => yuyv_to_frame(bytes, width, height),
            b"MJPG" => mjpeg_to_frame(bytes),
            b"RGB3" => rgb_to_frame(bytes, width, height),
            other => Err(format!(
                "Камера отдаёт {:?}, этот формат не разобран",
                String::from_utf8_lossy(other)
            )),
        }
    }
    struct Cam {
        stream: v4l::io::mmap::Stream<'static>,
        fourcc: FourCC,
        width: u32,
        height: u32,
    }
    fn open_device() -> Result<Cam, String> {
        let dev = Device::with_path("/dev/video0")
            .map_err(|_| "Камера недоступна. Выберите QR из файла.".to_owned())?;
        let mut chosen = None;
        for code in [b"YUYV", b"MJPG", b"RGB3"] {
            let mut format = dev
                .format()
                .map_err(|_| "Формат камеры недоступен".to_owned())?;
            format.width = 640;
            format.height = 480;
            format.fourcc = FourCC::new(code);
            if let Ok(set) = dev.set_format(&format)
                && set.fourcc.repr == *code
                && set.width > 0
                && set.height > 0
            {
                chosen = Some(set);
                break;
            }
        }
        let format = chosen.ok_or("Камера не отдала YUYV или MJPEG")?;
        let dev = Box::leak(Box::new(dev));
        let stream = v4l::io::mmap::Stream::with_buffers(dev, Type::VideoCapture, 2)
            .map_err(|_| "Не удалось включить камеру".to_owned())?;
        Ok(Cam {
            stream,
            fourcc: format.fourcc,
            width: format.width,
            height: format.height,
        })
    }
    fn grab_one(
        cam: &mut Cam,
        decode_text: bool,
    ) -> Result<(iced::widget::image::Handle, Option<String>), String> {
        let (buf, meta) =
            CaptureStream::next(&mut cam.stream).map_err(|_| "Кадр камеры не получен")?;
        let used = meta.bytesused as usize;
        let bytes = &buf[..used.min(buf.len())];
        let frame = decode(bytes, cam.fourcc, cam.width, cam.height)?;
        let text = (decode_text && cam.fourcc.repr == *b"YUYV")
            .then(|| yuyv_text(bytes, cam.width, cam.height))
            .flatten();
        Ok((frame.preview, text))
    }
    pub(super) fn open() -> Result<(), String> {
        close();
        let (tx, rx) = std::sync::mpsc::channel();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("rtrust-qr".into())
            .spawn(move || {
                let mut cam = match open_device() {
                    Ok(cam) => {
                        let _ = ready_tx.send(Ok(()));
                        cam
                    }
                    Err(error) => {
                        let _ = ready_tx.send(Err(error));
                        return;
                    }
                };
                let mut seen = std::time::Instant::now() - std::time::Duration::from_secs(1);
                loop {
                    if rx.try_recv().is_ok_and(|job| matches!(job, Job::Stop))
                        || rx
                            .try_recv()
                            .is_err_and(|err| err == std::sync::mpsc::TryRecvError::Disconnected)
                    {
                        break;
                    }
                    match grab_one(
                        &mut cam,
                        seen.elapsed() >= std::time::Duration::from_millis(250),
                    ) {
                        Ok((preview, text)) => {
                            if text.is_some() {
                                seen = std::time::Instant::now();
                            }
                            if let Ok(mut latest) = LATEST.lock() {
                                latest.preview = Some(preview);
                                if text.is_some() {
                                    latest.text = text;
                                }
                            }
                        }
                        Err(error) => {
                            if let Ok(mut latest) = LATEST.lock() {
                                latest.error = Some(error);
                            }
                            std::thread::sleep(std::time::Duration::from_millis(40));
                        }
                    }
                }
            })
            .map_err(|_| "Не удалось запустить сканер".to_owned())?;
        ready_rx
            .recv_timeout(std::time::Duration::from_secs(8))
            .map_err(|_| "Камера не ответила".to_owned())??;
        *JOBS.lock().map_err(|_| "Камера занята".to_owned())? = Some(tx);
        Ok(())
    }
    pub(super) fn close() {
        if let Ok(mut jobs) = JOBS.lock()
            && let Some(jobs) = jobs.take()
        {
            let _ = jobs.send(Job::Stop);
        }
        if let Ok(mut latest) = LATEST.lock() {
            *latest = Latest {
                preview: None,
                text: None,
                error: None,
            };
        }
    }
    pub(super) fn poll() -> Option<Result<Frame, String>> {
        let mut latest = LATEST.lock().ok()?;
        if let Some(error) = latest.error.take() {
            return Some(Err(error));
        }
        Some(Ok(Frame {
            preview: latest.preview.clone()?,
            text: latest.text.clone(),
        }))
    }
}

#[cfg(target_os = "linux")]
pub(super) fn open() -> Result<(), String> {
    camera::open()
}
#[cfg(not(target_os = "linux"))]
pub(super) fn open() -> Result<(), String> {
    Err("Сканер камеры в этой сборке недоступен. Выберите QR из файла.".into())
}
#[cfg(target_os = "linux")]
pub(super) fn close() {
    camera::close();
}
#[cfg(not(target_os = "linux"))]
pub(super) fn close() {}
#[cfg(target_os = "linux")]
pub(super) fn poll() -> Option<Result<Frame, String>> {
    camera::poll()
}
#[cfg(not(target_os = "linux"))]
pub(super) fn poll() -> Option<Result<Frame, String>> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn enrollment_keeps_origin_and_code_and_rejects_a_profile() {
        let raw = r#"{"kind":"rtrust_enrollment","version":1,"origin":"https://panel.example","code":"synthetic-code","expires_at":180}"#;
        let (origin, code) = enrollment(raw).unwrap();
        assert_eq!(origin, "https://panel.example");
        assert_eq!(code, "synthetic-code");
        assert!(enrollment("hostname='vpn.example'\n").is_none());
    }
}
