// FPS Boost: patches the GOT of libminecraftpe.so (no game offsets needed)
#include <EGL/egl.h>
#include <android/log.h>
#include <elf.h>
#include <link.h>
#include <sys/mman.h>
#include <unistd.h>
#include <cstdint>
#include <cstring>
#include <thread>
#include <chrono>

#define LOG(...) __android_log_print(ANDROID_LOG_INFO, "FpsBoost", __VA_ARGS__)

namespace {
constexpr unsigned kAniso = 0x84FE; // GL_TEXTURE_MAX_ANISOTROPY_EXT

using SwapFn  = EGLBoolean (*)(EGLDisplay, EGLSurface);
using IntvFn  = EGLBoolean (*)(EGLDisplay, EGLint);
using TexfFn  = void (*)(unsigned, unsigned, float);
using TexiFn  = void (*)(unsigned, unsigned, int);

SwapFn realSwap; IntvFn realInterval; TexfFn realTexf; TexiFn realTexi;

EGLBoolean mySwap(EGLDisplay d, EGLSurface s) {
    static thread_local bool done = false;
    if (!done) { eglSwapInterval(d, 0); done = true; }
    return realSwap(d, s);
}
EGLBoolean myInterval(EGLDisplay d, EGLint) { return realInterval(d, 0); }
void myTexf(unsigned t, unsigned p, float v) { realTexf(t, p, p == kAniso ? 1.0f : v); }
void myTexi(unsigned t, unsigned p, int v)   { realTexi(t, p, p == kAniso ? 1 : v); }

struct Hook { const char* name; void* repl; void** orig; };
Hook hooks[] = {
    {"eglSwapBuffers",  (void*)mySwap,     (void**)&realSwap},
    {"eglSwapInterval", (void*)myInterval, (void**)&realInterval},
    {"glTexParameterf", (void*)myTexf,     (void**)&realTexf},
    {"glTexParameteri", (void*)myTexi,     (void**)&realTexi},
};

#if defined(__aarch64__)
void patchTable(ElfW(Addr) base, const ElfW(Rela)* rel, size_t bytes,
                const ElfW(Sym)* sym, const char* str) {
    if (!rel) return;
    const long page = sysconf(_SC_PAGESIZE);
    for (size_t i = 0; i < bytes / sizeof(ElfW(Rela)); ++i) {
        auto type = ELF64_R_TYPE(rel[i].r_info);
        if (type != R_AARCH64_JUMP_SLOT && type != R_AARCH64_GLOB_DAT) continue;
        const char* name = str + sym[ELF64_R_SYM(rel[i].r_info)].st_name;
        for (auto& h : hooks) {
            if (std::strcmp(name, h.name) != 0) continue;
            void** slot = (void**)(base + rel[i].r_offset);
            void* start = (void*)((uintptr_t)slot & ~(uintptr_t)(page - 1));
            if (*slot == h.repl || mprotect(start, page, PROT_READ | PROT_WRITE) != 0) continue;
            *h.orig = *slot;
            __atomic_store_n(slot, h.repl, __ATOMIC_SEQ_CST);
            LOG("hooked %s", name);
        }
    }
}
#endif

int onLib(dl_phdr_info* info, size_t, void*) {
    if (!info->dlpi_name || !std::strstr(info->dlpi_name, "libminecraftpe.so")) return 0;
#if defined(__aarch64__)
    ElfW(Addr) base = info->dlpi_addr;
    for (int i = 0; i < info->dlpi_phnum; ++i) {
        if (info->dlpi_phdr[i].p_type != PT_DYNAMIC) continue;
        const ElfW(Sym)* sym = nullptr; const char* str = nullptr;
        const ElfW(Rela)* plt = nullptr; const ElfW(Rela)* rela = nullptr;
        size_t pltSize = 0, relaSize = 0;
        for (auto* d = (const ElfW(Dyn)*)(base + info->dlpi_phdr[i].p_vaddr); d->d_tag != DT_NULL; ++d) {
            if (d->d_tag == DT_SYMTAB)   sym = (const ElfW(Sym)*)(base + d->d_un.d_ptr);
            if (d->d_tag == DT_STRTAB)   str = (const char*)(base + d->d_un.d_ptr);
            if (d->d_tag == DT_JMPREL)   plt = (const ElfW(Rela)*)(base + d->d_un.d_ptr);
            if (d->d_tag == DT_PLTRELSZ) pltSize = d->d_un.d_val;
            if (d->d_tag == DT_RELA)     rela = (const ElfW(Rela)*)(base + d->d_un.d_ptr);
            if (d->d_tag == DT_RELASZ)   relaSize = d->d_un.d_val;
        }
        if (sym && str) {
            patchTable(base, plt, pltSize, sym, str);
            patchTable(base, rela, relaSize, sym, str);
        }
    }
#endif
    return 1;
}

__attribute__((constructor)) void start() {
    std::thread([] {
        for (int i = 0; i < 600; ++i) {
            if (dl_iterate_phdr(onLib, nullptr) == 1) return;
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        LOG("libminecraftpe.so not found");
    }).detach();
}
}
