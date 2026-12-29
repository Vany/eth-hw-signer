//! Reset-surviving breadcrumb in SRAM1 `.uninit.breadcrumb`.

pub const MAGIC: u32 = 0x4853_4542;

#[repr(C)]
pub struct Breadcrumb {
    pub magic: u32,
    pub stage: u32,
    pub go_dfu: u32,
    pub persisted: u32,
    pub cfsr: u32,
    pub hfsr: u32,
    pub bfar: u32,
    pub pc: u32,
    pub boots: u32,
    pub vtor_fixup: u32,
}

#[link_section = ".uninit.breadcrumb"]
static mut BC: Breadcrumb = Breadcrumb {
    magic: 0,
    stage: 0,
    go_dfu: 0,
    persisted: 0,
    cfsr: 0,
    hfsr: 0,
    bfar: 0,
    pc: 0,
    boots: 0,
    vtor_fixup: 0,
};

pub fn with<F, R>(f: F) -> R
where
    F: FnOnce(&mut Breadcrumb) -> R,
{
    unsafe { f(&mut *core::ptr::addr_of_mut!(BC)) }
}

pub fn init_if_invalid() {
    with(|bc| {
        if bc.magic != MAGIC {
            *bc = Breadcrumb {
                magic: MAGIC,
                stage: 0,
                go_dfu: 0,
                persisted: 0,
                cfsr: 0,
                hfsr: 0,
                bfar: 0,
                pc: 0,
                boots: 0,
                vtor_fixup: 0,
            };
        }
    });
}

pub fn as_bytes() -> &'static [u8; 40] {
    unsafe { core::mem::transmute(core::ptr::addr_of!(BC)) }
}