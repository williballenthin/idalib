use std::ffi::CString;
use std::iter;
use std::marker::PhantomData;
use std::mem::MaybeUninit;
use std::ops::{Bound, Range, RangeBounds};
#[cfg(not(feature = "plugin"))]
use std::path::{Path, PathBuf};

use autocxx::prelude::*;

use crate::auto::AnalysisQueue;
use crate::bookmarks::Bookmarks;
use crate::decompiler::CFunction;
use crate::ffi::BADADDR;
use crate::ffi::auto::{auto_is_ok, auto_mark_range};
use crate::ffi::bytes::*;
use crate::ffi::comments::{
    E_NEXT, E_PREV, append_cmt, idalib_get_cmt, idalib_get_extra_cmt, set_cmt,
};
use crate::ffi::conversions::idalib_ea2str;
use crate::ffi::dbg::is_debugger_on;
use crate::ffi::entry::{
    get_entry, get_entry_ordinal, get_entry_qty, idalib_entry_forwarder, idalib_entry_name,
};
use crate::ffi::func::{
    add_func, del_func, get_func, get_func_qty, getn_func, idalib_get_func_cmt, idalib_set_func_cmt,
};
#[cfg(not(feature = "plugin"))]
use crate::ffi::hexrays::term_hexrays_plugin;
use crate::ffi::hexrays::{change_hexrays_config, decompile_function, init_hexrays_plugin};
#[cfg(not(feature = "plugin"))]
use crate::ffi::ida::{auto_wait, close_database_with, open_database_quiet};
use crate::ffi::ida::{
    idalib_process_config_directive, is_decompiler_available, make_signatures, set_screen_ea,
};
use crate::ffi::insn::decode;
use crate::ffi::nalt::idalib_get_imports;
use crate::ffi::name::idalib_get_ea_name;
use crate::ffi::netnode::idalib_netnode_check;
use crate::ffi::plugin::find_plugin;
use crate::ffi::processor::get_ph;
use crate::ffi::search::{idalib_find_defined, idalib_find_imm, idalib_find_text};
use crate::ffi::segment::{
    get_fileregion_offset, get_segm_by_name, get_segm_qty, getnseg, getseg, move_segm_code_t,
    rebase_program, set_segment_addressing,
};
use crate::ffi::strings::{
    idalib_get_strlit_contents, idalib_synth_string_set_strings, synth_string_forget,
    synth_string_register_provider,
};
use crate::ffi::typeinf::{idalib_format_cfunc_decls, idalib_format_decls};
use crate::ffi::util::{get_imagebase, is_align_insn, next_head, prev_head, str2reg};
use crate::ffi::xref::{xrefblk_t, xrefblk_t_first_from, xrefblk_t_first_to};
use crate::func::{Function, FunctionId};
use crate::hooks::{IDBEventHook, IDBEvents, hook_idb_events};
use crate::import::Import;
use crate::insn::{Insn, Operand, Register, X86SegmentRegister};
use crate::meta::{Metadata, MetadataMut};
use crate::name::NameList;
use crate::netnode::NetNode;
use crate::plugin::Plugin;
use crate::processor::Processor;
use crate::segment::{MoveSegmentFlags, Segment, SegmentId};
use crate::strings::{StringList, StringType, SyntheticString};
use crate::typeinf::FormatDeclsOptions;
use crate::xref::{XRef, XRefQuery};
use crate::{Address, AddressFlags, IDAError, IDARuntimeHandle, prepare_library};

pub struct IDB {
    #[cfg(not(feature = "plugin"))]
    path: PathBuf,
    #[cfg(not(feature = "plugin"))]
    save: bool,
    decompiler: bool,
    _guard: IDARuntimeHandle,
    _marker: PhantomData<*const ()>,
}

#[derive(Debug, Clone)]
#[cfg(not(feature = "plugin"))]
pub struct IDBOpenOptions {
    idb: Option<PathBuf>,
    ftype: Option<String>,
    args: Vec<String>,
    save: bool,
    auto_analyse: bool,
}

#[cfg(not(feature = "plugin"))]
impl Default for IDBOpenOptions {
    fn default() -> Self {
        Self {
            idb: None,
            ftype: None,
            args: Vec::new(),
            save: false,
            auto_analyse: true,
        }
    }
}

#[cfg(not(feature = "plugin"))]
impl IDBOpenOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn idb(&mut self, path: impl AsRef<Path>) -> &mut Self {
        self.idb = Some(path.as_ref().to_owned());
        self
    }

    pub fn save(&mut self, save: bool) -> &mut Self {
        self.save = save;
        self
    }

    pub fn file_type(&mut self, ftype: impl AsRef<str>) -> &mut Self {
        self.ftype = Some(ftype.as_ref().to_owned());
        self
    }

    pub fn auto_analyse(&mut self, auto_analyse: bool) -> &mut Self {
        self.auto_analyse = auto_analyse;
        self
    }

    /// Add an IDA command-line switch for the load, such as `-R` to load the resources of a PE
    /// file. IDA stops the process when it does not accept a switch at load time, for example
    /// `-T`.
    pub fn arg(&mut self, arg: impl Into<String>) -> &mut Self {
        self.args.push(arg.into());
        self
    }

    pub fn open(&self, path: impl AsRef<Path>) -> Result<IDB, IDAError> {
        let mut args = self.args.clone();

        if let Some(ftype) = self.ftype.as_ref() {
            args.push(format!("-T{ftype}"));
        }

        if let Some(idb_path) = self.idb.as_ref() {
            args.push("-c".to_owned());
            args.push(format!("-o{}", idb_path.display()));
        }

        IDB::open_full_with(path, self.auto_analyse, self.save, &args)
    }
}

impl IDB {
    #[cfg(not(feature = "plugin"))]
    pub fn open(path: impl AsRef<Path>) -> Result<Self, IDAError> {
        Self::open_with(path, true, false)
    }

    #[cfg(not(feature = "plugin"))]
    pub fn open_with(
        path: impl AsRef<Path>,
        auto_analyse: bool,
        save: bool,
    ) -> Result<Self, IDAError> {
        Self::open_full_with(path, auto_analyse, save, &[] as &[&str])
    }

    #[cfg(not(feature = "plugin"))]
    fn open_full_with(
        path: impl AsRef<Path>,
        auto_analyse: bool,
        save: bool,
        args: &[impl AsRef<str>],
    ) -> Result<Self, IDAError> {
        let _guard = prepare_library();
        let path = path.as_ref();

        if !path.exists() || !path.is_file() {
            return Err(IDAError::not_found(path));
        }

        open_database_quiet(path, auto_analyse, args)?;

        let decompiler = is_decompiler_available() && unsafe { init_hexrays_plugin(0.into()) };

        Ok(Self {
            path: path.to_owned(),
            save,
            decompiler,
            _guard,
            _marker: PhantomData,
        })
    }

    #[cfg(feature = "plugin")]
    pub fn current() -> Result<Self, IDAError> {
        let _guard = prepare_library();

        Ok(Self {
            decompiler: is_decompiler_available() && unsafe { init_hexrays_plugin(0.into()) },
            _guard,
            _marker: PhantomData,
        })
    }

    #[cfg(not(feature = "plugin"))]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[cfg(not(feature = "plugin"))]
    pub fn save_on_close(&mut self, status: bool) {
        self.save = status;
    }

    #[cfg(not(feature = "plugin"))]
    pub fn auto_wait(&mut self) -> bool {
        unsafe { auto_wait() }
    }

    pub fn set_screen_address(&mut self, ea: Address) {
        set_screen_ea(ea.into());
    }

    pub fn make_signatures(&mut self, only_pat: bool) -> Result<(), IDAError> {
        make_signatures(only_pat)
    }

    pub fn format_decls(&self) -> Result<String, IDAError> {
        // `INCL_DEPS` pulls in definitions reachable by value, while `DEF_FWD`
        // covers types only reachable through pointers.
        self.format_decls_with(FormatDeclsOptions::INCL_DEPS | FormatDeclsOptions::DEF_FWD)
    }

    pub fn format_decls_with(&self, options: FormatDeclsOptions) -> Result<String, IDAError> {
        unsafe { idalib_format_decls(options.bits()) }.map_err(IDAError::ffi)
    }

    pub fn format_cfunc_decls<'a>(&'a self, cfunc: &CFunction<'a>) -> Result<String, IDAError> {
        // `INCL_DEPS` pulls in definitions reachable by value, while `DEF_FWD`
        // covers types only reachable through pointers.
        self.format_cfunc_decls_with(
            cfunc,
            FormatDeclsOptions::INCL_DEPS | FormatDeclsOptions::DEF_FWD,
        )
    }

    pub fn format_cfunc_decls_with<'a>(
        &'a self,
        cfunc: &CFunction<'a>,
        options: FormatDeclsOptions,
    ) -> Result<String, IDAError> {
        unsafe { idalib_format_cfunc_decls(cfunc.as_ptr(), options.bits()) }.map_err(IDAError::ffi)
    }

    pub fn decompiler_available(&self) -> bool {
        self.decompiler
    }

    pub fn modify_decompiler_config(&mut self, directive: impl AsRef<str>) -> Result<(), IDAError> {
        if !self.decompiler {
            return Err(IDAError::ffi_with("no decompiler available"));
        }

        let directive = directive.as_ref();
        let s = CString::new(directive).map_err(IDAError::ffi)?;

        if unsafe { change_hexrays_config(s.as_ptr()) } {
            Ok(())
        } else {
            Err(IDAError::ffi_with(format!(
                "failed to apply hexrays config directive `{directive}`"
            )))
        }
    }

    pub fn modify_ida_config(&mut self, directive: impl AsRef<str>) -> Result<(), IDAError> {
        let s = CString::new(directive.as_ref()).map_err(IDAError::ffi)?;
        unsafe { idalib_process_config_directive(s.as_ptr()) };
        Ok(())
    }

    pub fn meta(&self) -> Metadata<'_> {
        Metadata::new()
    }

    pub fn meta_mut(&mut self) -> MetadataMut<'_> {
        MetadataMut::new()
    }

    pub fn processor(&self) -> Processor<'_> {
        let ptr = unsafe { get_ph() };
        Processor::from_ptr(ptr)
    }

    pub fn entries(&self) -> EntryPointIter<'_> {
        let limit = unsafe { get_entry_qty() };
        EntryPointIter {
            index: 0,
            limit,
            _marker: PhantomData,
        }
    }

    pub fn function_at(&self, ea: Address) -> Option<Function<'_>> {
        let ptr = unsafe { get_func(ea.into()) };

        if ptr.is_null() {
            return None;
        }

        Some(Function::from_ptr(ptr))
    }

    pub fn add_function(&mut self, start: Address) -> Result<(), IDAError> {
        self.add_function_with(start, BADADDR.into())
    }

    pub fn add_function_with(&mut self, start: Address, end: Address) -> Result<(), IDAError> {
        if unsafe { add_func(start.into(), end.into()) } {
            Ok(())
        } else {
            Err(IDAError::ffi_with(format!(
                "failed to add function at {start:#x}"
            )))
        }
    }

    pub fn remove_function(&mut self, start: Address) -> Result<(), IDAError> {
        if unsafe { del_func(start.into()) } {
            Ok(())
        } else {
            Err(IDAError::ffi_with(format!(
                "failed to delete function at {start:#x}"
            )))
        }
    }

    pub fn next_head(&self, ea: Address) -> Option<Address> {
        self.next_head_with(ea, BADADDR.into())
    }

    pub fn next_head_with(&self, ea: Address, max_ea: Address) -> Option<Address> {
        let next = unsafe { next_head(ea.into(), max_ea.into()) };
        if next == BADADDR {
            None
        } else {
            Some(next.into())
        }
    }

    pub fn prev_head(&self, ea: Address) -> Option<Address> {
        self.prev_head_with(ea, 0)
    }

    pub fn prev_head_with(&self, ea: Address, min_ea: Address) -> Option<Address> {
        let prev = unsafe { prev_head(ea.into(), min_ea.into()) };
        if prev == BADADDR {
            None
        } else {
            Some(prev.into())
        }
    }

    pub fn insn_at(&self, ea: Address) -> Option<Insn> {
        let insn = decode(ea.into())?;
        Some(Insn::from_repr(insn))
    }

    /// The segment register that an x86 instruction prefix selects, such as `fs` in
    /// `mov eax, fs:30h`. Returns `None` on other processors.
    pub fn x86_segment_prefix(&self, insn: &Insn) -> Option<X86SegmentRegister> {
        if !self.processor().family().is_386() {
            return None;
        }
        insn.x86_segment_prefix()
    }

    /// Whether an x86 memory operand is encoded with a SIB byte, such as `[esp+4]` or
    /// `[ecx+esi+30h]`. Returns `false` for other operands and on other processors.
    pub fn x86_has_sib(&self, operand: &Operand) -> bool {
        self.processor().family().is_386() && operand.x86_has_sib()
    }

    pub fn decompile<'a>(&'a self, f: &Function<'a>) -> Result<CFunction<'a>, IDAError> {
        self.decompile_with(f, false)
    }

    pub fn decompile_with<'a>(
        &'a self,
        f: &Function<'a>,
        all_blocks: bool,
    ) -> Result<CFunction<'a>, IDAError> {
        if !self.decompiler {
            return Err(IDAError::ffi_with("no decompiler available"));
        }

        Ok(unsafe {
            decompile_function(f.start_address().into(), all_blocks)
                .map(|f| CFunction::new(f).expect("null pointer checked"))?
        })
    }

    pub fn function_by_id(&self, id: FunctionId) -> Option<Function<'_>> {
        let ptr = unsafe { getn_func(id) };

        if ptr.is_null() {
            return None;
        }

        Some(Function::from_ptr(ptr))
    }

    pub fn functions<'a>(&'a self) -> impl Iterator<Item = (FunctionId, Function<'a>)> + 'a {
        (0..self.function_count()).filter_map(|id| self.function_by_id(id).map(|f| (id, f)))
    }

    pub fn function_count(&self) -> usize {
        unsafe { get_func_qty() }
    }

    /// The heads in `range`, starting at the first head at or after its start.
    pub fn heads(&self, range: impl RangeBounds<Address>) -> impl Iterator<Item = Address> + '_ {
        let (start, end) = bounds_to_range(range);
        let first = if start >= end {
            None
        } else if self.flags_at(start).is_head() {
            Some(start)
        } else {
            self.next_head_with(start, end)
        };
        iter::successors(first, move |&ea| self.next_head_with(ea, end))
    }

    pub fn segment_at(&self, ea: Address) -> Option<Segment<'_>> {
        let ptr = unsafe { getseg(ea.into()) };

        if ptr.is_null() {
            return None;
        }

        Some(Segment::from_ptr(ptr))
    }

    pub fn segment_by_id(&self, id: SegmentId) -> Option<Segment<'_>> {
        let ptr = unsafe { getnseg((id as i32).into()) };

        if ptr.is_null() {
            return None;
        }

        Some(Segment::from_ptr(ptr))
    }

    pub fn segment_by_name(&self, name: impl AsRef<str>) -> Option<Segment<'_>> {
        let s = CString::new(name.as_ref()).ok()?;
        let ptr = unsafe { get_segm_by_name(s.as_ptr()) };

        if ptr.is_null() {
            return None;
        }

        Some(Segment::from_ptr(ptr))
    }

    pub fn segments<'a>(&'a self) -> impl Iterator<Item = (SegmentId, Segment<'a>)> + 'a {
        (0..self.segment_count()).filter_map(|id| self.segment_by_id(id).map(|s| (id, s)))
    }

    pub fn segment_count(&self) -> usize {
        unsafe { get_segm_qty().0 as _ }
    }

    pub fn file_offset(&self, ea: Address) -> Option<u64> {
        let offset = unsafe { get_fileregion_offset(ea.into()) };
        u64::try_from(offset.0).ok()
    }

    pub fn register_by_name(&self, name: impl AsRef<str>) -> Option<Register> {
        let s = CString::new(name.as_ref()).ok()?;
        let id = unsafe { str2reg(s.as_ptr()).0 };

        if id == -1 { None } else { Some(id as _) }
    }

    pub fn insn_alignment_at(&self, ea: Address) -> Option<usize> {
        let align = unsafe { is_align_insn(ea.into()).0 };
        if align == 0 { None } else { Some(align as _) }
    }

    pub fn first_xref_from(&self, ea: Address, flags: XRefQuery) -> Option<XRef<'_>> {
        let mut xref = MaybeUninit::<xrefblk_t>::zeroed();
        let found =
            unsafe { xrefblk_t_first_from(xref.as_mut_ptr(), ea.into(), flags.bits().into()) };

        if found {
            Some(XRef::from_repr(unsafe { xref.assume_init() }))
        } else {
            None
        }
    }

    pub fn first_xref_to(&self, ea: Address, flags: XRefQuery) -> Option<XRef<'_>> {
        let mut xref = MaybeUninit::<xrefblk_t>::zeroed();
        let found =
            unsafe { xrefblk_t_first_to(xref.as_mut_ptr(), ea.into(), flags.bits().into()) };

        if found {
            Some(XRef::from_repr(unsafe { xref.assume_init() }))
        } else {
            None
        }
    }

    pub fn xrefs_to(&self, ea: Address) -> impl Iterator<Item = XRef<'_>> {
        iter::successors(self.first_xref_to(ea, XRefQuery::ALL), XRef::next_to)
    }

    pub fn xrefs_from(&self, ea: Address) -> impl Iterator<Item = XRef<'_>> {
        iter::successors(self.first_xref_from(ea, XRefQuery::ALL), XRef::next_from)
    }

    pub fn get_cmt(&self, ea: Address) -> Option<String> {
        self.get_cmt_with(ea, false)
    }

    pub fn get_cmt_with(&self, ea: Address, rptble: bool) -> Option<String> {
        let s = unsafe { idalib_get_cmt(ea.into(), rptble) };

        if s.is_empty() { None } else { Some(s) }
    }

    pub fn get_func_cmt(&self, ea: Address) -> Option<String> {
        self.get_func_cmt_with(ea, false)
    }

    pub fn get_func_cmt_with(&self, ea: Address, rptble: bool) -> Option<String> {
        let f = self.function_at(ea)?;
        let s = unsafe { idalib_get_func_cmt(f.as_ptr() as _, rptble) }.ok()?;

        if s.is_empty() { None } else { Some(s) }
    }

    /// The anterior extra comment lines at `ea`, which IDA shows before the item, in order and
    /// up to the first missing line.
    pub fn anterior_comments(&self, ea: Address) -> Vec<String> {
        self.extra_comments(ea, E_PREV)
    }

    /// The posterior extra comment lines at `ea`, which IDA shows after the item, in order and
    /// up to the first missing line.
    pub fn posterior_comments(&self, ea: Address) -> Vec<String> {
        self.extra_comments(ea, E_NEXT)
    }

    fn extra_comments(&self, ea: Address, first: i32) -> Vec<String> {
        (first..first + (E_NEXT - E_PREV))
            .map_while(|what| {
                let mut line = String::new();
                unsafe { idalib_get_extra_cmt(ea.into(), what, &mut line) }.then_some(line)
            })
            .collect()
    }

    pub fn set_cmt(&self, ea: Address, comm: impl AsRef<str>) -> Result<(), IDAError> {
        self.set_cmt_with(ea, comm, false)
    }

    pub fn set_cmt_with(
        &self,
        ea: Address,
        comm: impl AsRef<str>,
        rptble: bool,
    ) -> Result<(), IDAError> {
        let s = CString::new(comm.as_ref()).map_err(IDAError::ffi)?;
        if unsafe { set_cmt(ea.into(), s.as_ptr(), rptble) } {
            Ok(())
        } else {
            Err(IDAError::ffi_with(format!(
                "failed to set comment at {ea:#x}"
            )))
        }
    }

    pub fn set_func_cmt(&self, ea: Address, comm: impl AsRef<str>) -> Result<(), IDAError> {
        self.set_func_cmt_with(ea, comm, false)
    }

    pub fn set_func_cmt_with(
        &self,
        ea: Address,
        comm: impl AsRef<str>,
        rptble: bool,
    ) -> Result<(), IDAError> {
        let f = self
            .function_at(ea)
            .ok_or_else(|| IDAError::ffi_with(format!("no function found at address {ea:#x}")))?;
        let s = CString::new(comm.as_ref()).map_err(IDAError::ffi)?;
        if unsafe { idalib_set_func_cmt(f.as_ptr() as _, s.as_ptr(), rptble) } {
            Ok(())
        } else {
            Err(IDAError::ffi_with(format!(
                "failed to set function comment at {ea:#x}"
            )))
        }
    }

    pub fn append_cmt(&self, ea: Address, comm: impl AsRef<str>) -> Result<(), IDAError> {
        self.append_cmt_with(ea, comm, false)
    }

    pub fn append_cmt_with(
        &self,
        ea: Address,
        comm: impl AsRef<str>,
        rptble: bool,
    ) -> Result<(), IDAError> {
        let s = CString::new(comm.as_ref()).map_err(IDAError::ffi)?;
        if unsafe { append_cmt(ea.into(), s.as_ptr(), rptble) } {
            Ok(())
        } else {
            Err(IDAError::ffi_with(format!(
                "failed to append comment at {ea:#x}"
            )))
        }
    }

    pub fn remove_cmt(&self, ea: Address) -> Result<(), IDAError> {
        self.remove_cmt_with(ea, false)
    }

    pub fn remove_cmt_with(&self, ea: Address, rptble: bool) -> Result<(), IDAError> {
        if unsafe { set_cmt(ea.into(), c"".as_ptr(), rptble) } {
            Ok(())
        } else {
            Err(IDAError::ffi_with(format!(
                "failed to remove comment at {ea:#x}"
            )))
        }
    }

    pub fn remove_func_cmt(&self, ea: Address) -> Result<(), IDAError> {
        self.remove_func_cmt_with(ea, false)
    }

    pub fn remove_func_cmt_with(&self, ea: Address, rptble: bool) -> Result<(), IDAError> {
        let f = self
            .function_at(ea)
            .ok_or_else(|| IDAError::ffi_with(format!("no function found at address {ea:#x}")))?;
        if unsafe { idalib_set_func_cmt(f.as_ptr(), c"".as_ptr(), rptble) } {
            Ok(())
        } else {
            Err(IDAError::ffi_with(format!(
                "failed to remove comment at {ea:#x}"
            )))
        }
    }

    pub fn bookmarks(&self) -> Bookmarks<'_> {
        Bookmarks::new(self)
    }

    pub fn find_text(&self, start_ea: Address, text: impl AsRef<str>) -> Option<Address> {
        let s = CString::new(text.as_ref()).ok()?;
        let addr = unsafe { idalib_find_text(start_ea.into(), s.as_ptr()) };
        if addr == BADADDR {
            None
        } else {
            Some(addr.into())
        }
    }

    pub fn find_text_iter<'a, T>(&'a self, text: T) -> impl Iterator<Item = Address> + 'a
    where
        T: AsRef<str> + 'a,
    {
        let mut cur = Some(0u64);
        std::iter::from_fn(move || {
            let found = self.find_text(cur?, text.as_ref())?;
            cur = self.find_defined(found);
            Some(found)
        })
    }

    pub fn find_imm(&self, start_ea: Address, imm: u32) -> Option<Address> {
        let addr = unsafe { idalib_find_imm(start_ea.into(), imm.into()) };
        if addr == BADADDR {
            None
        } else {
            Some(addr.into())
        }
    }

    pub fn find_imm_iter<'a>(&'a self, imm: u32) -> impl Iterator<Item = Address> + 'a {
        let mut cur = 0u64;
        std::iter::from_fn(move || {
            cur = self.find_imm(cur, imm)?;
            Some(cur)
        })
    }

    pub fn find_defined(&self, start_ea: Address) -> Option<Address> {
        let addr = unsafe { idalib_find_defined(start_ea.into()) };
        if addr == BADADDR {
            None
        } else {
            Some(addr.into())
        }
    }

    pub fn strings(&self) -> StringList<'_> {
        StringList::new(self)
    }

    /// The text of the string literal at `ea`, decoded as `string_type`, as UTF-8 and without
    /// its NUL terminator. IDA chooses the length, as for IDAPython's
    /// `get_strlit_contents(ea, -1, string_type)`: where IDA defined a string item at `ea`, it
    /// reads the bytes of that item, so a UTF-16 string read as [`StringType::C`] gives its
    /// text. Returns `None` when IDA finds no string at `ea`.
    pub fn string_literal_at(&self, ea: Address, string_type: StringType) -> Option<String> {
        let mut text = String::new();
        unsafe { idalib_get_strlit_contents(ea.into(), string_type.kind(), &mut text) }
            .then_some(text)
    }

    pub fn names(&self) -> crate::name::NameList<'_> {
        NameList::new(self)
    }

    pub fn address_to_string(&self, ea: Address) -> Option<String> {
        let s = unsafe { idalib_ea2str(ea.into()) };

        if s.is_empty() { None } else { Some(s) }
    }

    pub fn flags_at(&self, ea: Address) -> AddressFlags<'_> {
        AddressFlags::new(unsafe { get_flags(ea.into()) })
    }

    pub fn image_base(&self) -> Address {
        unsafe { get_imagebase() }.into()
    }

    pub fn get_byte(&self, ea: Address) -> u8 {
        unsafe { idalib_get_byte(ea.into()) }
    }

    pub fn get_word(&self, ea: Address) -> u16 {
        unsafe { idalib_get_word(ea.into()) }
    }

    pub fn get_dword(&self, ea: Address) -> u32 {
        unsafe { idalib_get_dword(ea.into()) }
    }

    pub fn get_qword(&self, ea: Address) -> u64 {
        unsafe { idalib_get_qword(ea.into()) }
    }

    pub fn get_bytes(&self, ea: Address, size: usize) -> Vec<u8> {
        let mut buf = Vec::with_capacity(size);

        let Ok(new_len) = (unsafe { idalib_get_bytes(ea.into(), &mut buf) }) else {
            return Vec::with_capacity(0);
        };

        unsafe {
            buf.set_len(new_len);
        }

        buf
    }

    /// The name at `ea`, including dummy names such as `sub_10001000`.
    pub fn name_at(&self, ea: Address) -> Option<String> {
        let name = unsafe { idalib_get_ea_name(ea.into()) };
        if name.is_empty() { None } else { Some(name) }
    }

    pub fn is_mapped(&self, ea: Address) -> bool {
        unsafe { is_mapped(ea.into()) }
    }

    /// The `size` bytes at `ea`, with `None` for each byte that has no value, such as a byte of
    /// `.bss`.
    pub fn get_loaded_bytes(&self, ea: Address, size: usize) -> Result<Vec<Option<u8>>, IDAError> {
        let mut bytes = vec![0; size];
        let mut mask = vec![0; size.div_ceil(8)];
        let read = unsafe { idalib_get_loaded_bytes(ea.into(), &mut bytes, &mut mask) };
        if read < 0 {
            return Err(IDAError::ffi_with(format!(
                "failed to read {size:#x} bytes at {ea:#x}"
            )));
        }
        Ok(bytes
            .into_iter()
            .enumerate()
            .map(|(i, byte)| (mask[i / 8] & (1 << (i % 8)) != 0).then_some(byte))
            .collect())
    }

    /// Queue the addresses for auto-analysis, which runs at the next [`IDB::auto_wait`].
    pub fn mark_for_analysis(&mut self, range: Range<Address>, queue: AnalysisQueue) {
        unsafe {
            auto_mark_range(
                range.start.into(),
                range.end.into(),
                c_int(queue.as_atype()),
            )
        }
    }

    /// Whether all the auto-analysis queues are empty.
    pub fn is_auto_analysis_done(&self) -> bool {
        unsafe { auto_is_ok() }
    }

    /// Move every segment of the program by `delta` bytes.
    pub fn rebase(&mut self, delta: i64, flags: MoveSegmentFlags) -> Result<(), IDAError> {
        let code = unsafe { rebase_program(c_longlong(delta), c_int(flags.bits())) };
        if code == move_segm_code_t::MOVE_SEGM_OK {
            Ok(())
        } else {
            Err(IDAError::ffi_with(format!(
                "failed to rebase the program: error code {}",
                code as i32
            )))
        }
    }

    /// Change the addressing mode of the segment at `ea`, with the values that
    /// [`Segment::bitness`] returns: 0 for 16-bit, 1 for 32-bit, and 2 for 64-bit. IDA deletes
    /// the instructions, comments, and names of the segment.
    pub fn set_segment_bitness(&mut self, ea: Address, bitness: usize) -> Result<(), IDAError> {
        if unsafe { set_segment_addressing(ea.into(), bitness) } {
            Ok(())
        } else {
            Err(IDAError::ffi_with(format!(
                "failed to set the bitness of the segment at {ea:#x}"
            )))
        }
    }

    /// Whether a debugger session is active.
    pub fn is_debugger_on(&self) -> bool {
        unsafe { is_debugger_on() }
    }

    pub fn find_netnode(&self, name: impl AsRef<str>) -> Option<NetNode<'_>> {
        self.check_netnode(name.as_ref(), false)
    }

    /// The netnode with the name, which is created when the database has none.
    pub fn create_netnode(&mut self, name: impl AsRef<str>) -> Result<NetNode<'_>, IDAError> {
        let name = name.as_ref();
        self.check_netnode(name, true)
            .ok_or_else(|| IDAError::ffi_with(format!("failed to create netnode {name:?}")))
    }

    fn check_netnode(&self, name: &str, create: bool) -> Option<NetNode<'_>> {
        if name.is_empty() {
            return None;
        }
        let mut id = 0;
        unsafe { idalib_netnode_check(name, create, &mut id) }.then(|| NetNode::from_id(id))
    }

    /// Show the name in the Strings window for the synthetic strings of the provider, until the
    /// database closes. `id` is from the range that IDA leaves to plugins (0x80 and up).
    pub fn register_synthetic_string_provider(
        &mut self,
        id: u8,
        name: impl AsRef<str>,
    ) -> Result<(), IDAError> {
        let name = CString::new(name.as_ref()).map_err(IDAError::ffi)?;
        if unsafe { synth_string_register_provider(id, name.as_ptr()) } {
            Ok(())
        } else {
            Err(IDAError::ffi_with(format!(
                "failed to register synthetic string provider {id:#x}"
            )))
        }
    }

    /// Replace the synthetic strings of the provider at `ea`. IDA stores about one kilobyte at
    /// an address, so when the strings do not fit, it keeps the first ones, cuts or drops the
    /// rest, and this returns an error.
    pub fn set_synthetic_strings(
        &mut self,
        provider: u8,
        ea: Address,
        strings: &[SyntheticString],
    ) -> Result<(), IDAError> {
        let strings: Vec<_> = strings.iter().map(SyntheticString::to_ffi).collect();
        if unsafe { idalib_synth_string_set_strings(provider, ea.into(), &strings) } {
            Ok(())
        } else {
            Err(IDAError::ffi_with(format!(
                "failed to store all the synthetic strings at {ea:#x}"
            )))
        }
    }

    /// Remove the synthetic strings of the provider in the range.
    pub fn forget_synthetic_strings(&mut self, provider: u8, range: Range<Address>) {
        unsafe { synth_string_forget(provider, range.start.into(), range.end.into()) }
    }

    /// Call the handler for the events of the database, until the returned hook is dropped.
    pub fn hook_events(&self, handler: impl IDBEvents) -> Result<IDBEventHook, IDAError> {
        hook_idb_events(handler)
    }

    pub fn find_plugin(
        &self,
        name: impl AsRef<str>,
        load_if_needed: bool,
    ) -> Result<Plugin<'_>, IDAError> {
        let plugin = CString::new(name.as_ref()).map_err(IDAError::ffi)?;
        let ptr = unsafe { find_plugin(plugin.as_ptr(), load_if_needed) };

        if ptr.is_null() {
            Err(IDAError::ffi_with(format!(
                "failed to load {} plugin",
                name.as_ref()
            )))
        } else {
            Ok(Plugin::from_ptr(ptr as *const _))
        }
    }

    pub fn load_plugin(&self, name: impl AsRef<str>) -> Result<Plugin<'_>, IDAError> {
        self.find_plugin(name, true)
    }

    pub fn imports(&self) -> Result<impl Iterator<Item = Import>, IDAError> {
        let mut imports = Vec::new();
        if !unsafe { idalib_get_imports(&mut imports) } {
            return Err(IDAError::ffi_with("failed to enumerate imports"));
        }
        Ok(imports.into_iter().map(Import::from_ffi))
    }
}

#[cfg(not(feature = "plugin"))]
impl Drop for IDB {
    fn drop(&mut self) {
        if self.decompiler {
            unsafe {
                term_hexrays_plugin();
            }
        }
        close_database_with(self.save);
    }
}

fn bounds_to_range(range: impl RangeBounds<Address>) -> (Address, Address) {
    let start = match range.start_bound() {
        Bound::Included(&s) => s,
        Bound::Excluded(&s) => s.saturating_add(1),
        Bound::Unbounded => 0,
    };
    let end = match range.end_bound() {
        Bound::Included(&e) => e.saturating_add(1),
        Bound::Excluded(&e) => e,
        Bound::Unbounded => BADADDR.into(),
    };
    (start, end)
}

#[derive(Debug)]
pub struct EntryPoint<'a> {
    address: Address,
    ordinal: u64,
    _marker: PhantomData<&'a IDB>,
}

impl EntryPoint<'_> {
    pub fn address(&self) -> Address {
        self.address
    }

    pub fn name(&self) -> Option<String> {
        let name = unsafe { idalib_entry_name(self.ordinal.into()) }.ok()?;
        if name.is_empty() { None } else { Some(name) }
    }

    /// The forwarder of a forwarded export, such as `KERNEL32.BaseThreadInitThunk`.
    pub fn forwarder(&self) -> Option<String> {
        let forwarder = unsafe { idalib_entry_forwarder(self.ordinal.into()) }.ok()?;
        if forwarder.is_empty() {
            None
        } else {
            Some(forwarder)
        }
    }
}

pub struct EntryPointIter<'a> {
    index: usize,
    limit: usize,
    _marker: PhantomData<&'a IDB>,
}

impl<'a> Iterator for EntryPointIter<'a> {
    type Item = EntryPoint<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.index < self.limit {
            let index = self.index;
            self.index += 1;

            let ordinal = unsafe { get_entry_ordinal(index) };
            let addr = unsafe { get_entry(ordinal) };

            if addr != BADADDR {
                return Some(EntryPoint {
                    address: addr.into(),
                    ordinal: ordinal.0,
                    _marker: PhantomData,
                });
            }
        }

        None
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let lim = self.limit - self.index;
        (0, Some(lim))
    }
}
