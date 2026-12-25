use openh264::decoder::Decoder;
use openh264::formats::YUVSource;

/// 只解一帧关键帧（IDR），返回 RGB8（w*h*3）
pub fn decode_h264_keyframe(data: &[u8], width: u32, height: u32) -> Result<Vec<u8>, String> {
    let mut dec = Decoder::new().map_err(|e| format!("can't start the H.264 decoder: {e}"))?;
    let yuv = dec
        .decode(data)
        .map_err(|e| format!("can't decode the keyframe: {e}"))?
        .ok_or_else(|| "the keyframe contained no picture".to_string())?;
    let (w, h) = yuv.dimensions();
    if (w as u32, h as u32) != (width, height) {
        return Err(format!("decoded frame is {w}x{h}, expected {width}x{height}"));
    }
    let mut rgb = vec![0u8; yuv.rgb8_len()];
    yuv.write_rgb8(&mut rgb);
    Ok(rgb)
}

pub fn downscale_rgb(src: &[u8], sw: u32, sh: u32, max_width: u32) -> (Vec<u8>, u32, u32) {
    if max_width == 0 || sw <= max_width || sw == 0 || sh == 0 {
        return (src.to_vec(), sw, sh);
    }
    let dw = max_width;
    let dh = (((sh as u64) * (dw as u64) + (sw as u64) / 2) / (sw as u64)).max(1) as u32;
    let mut out = vec![0u8; (dw as usize) * (dh as usize) * 3];
    for y in 0..dh {
        let sy = ((y as u64) * (sh as u64) / (dh as u64)) as usize;
        for x in 0..dw {
            let sx = ((x as u64) * (sw as u64) / (dw as u64)) as usize;
            let si = (sy * sw as usize + sx) * 3;
            let di = (y as usize * dw as usize + x as usize) * 3;
            out[di..di + 3].copy_from_slice(&src[si..si + 3]);
        }
    }
    (out, dw, dh)
}

pub fn encode_png_rgb(width: u32, height: u32, rgb: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut out, width, height);
        enc.set_color(png::ColorType::Rgb);
        enc.set_depth(png::BitDepth::Eight);
        let mut writer = enc.write_header().map_err(|e| e.to_string())?;
        writer.write_image_data(rgb).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn downscale_keeps_aspect_and_reduces() {
        let src = vec![255u8; 4 * 2 * 3];
        let (out, w, h) = downscale_rgb(&src, 4, 2, 2);
        assert_eq!((w, h), (2, 1));
        assert_eq!(out.len(), 2 * 1 * 3);
        let (same, w, h) = downscale_rgb(&src, 4, 2, 0);
        assert_eq!((w, h), (4, 2));
        assert_eq!(same.len(), src.len());
    }

    #[test]
    fn png_has_signature_and_ihdr_size() {
        let rgb = vec![10u8; 8 * 4 * 3];
        let png = encode_png_rgb(8, 4, &rgb).unwrap();
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
        assert_eq!(u32::from_be_bytes(png[16..20].try_into().unwrap()), 8);
        assert_eq!(u32::from_be_bytes(png[20..24].try_into().unwrap()), 4);
    }
}
