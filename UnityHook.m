//
//  UnityHook.m — 独立 hook dylib，不修改 TencentBilliards.dylib
//
//  解决的问题:
//    原插件通过 dlsym(RTLD_DEFAULT, "il2cpp_xxx") 解析 30 个 Unity IL2CPP 符号。
//    自签/巨魔环境里 UnityFramework 以 RTLD_LOCAL 加载，RTLD_DEFAULT 找不到这些符号，
//    于是全部返回 NULL → 状态卡在「等待Unity加载」→ 功能开关不置位 → 按钮无效。
//
//  方案:
//    A) hook dlsym: 当系统的 dlsym 对 il2cpp_ 符号返回 NULL 时，
//       自己遍历所有已加载 image 的符号表(LC_SYMTAB)，找到真实地址返回。
//       这样原插件 30 个 dlsym 检查全部通过，功能开关正常置位。
//    B) hook dlopen: 加载 UnityFramework 时强制加 RTLD_GLOBAL（双保险）。
//
//  该 hook 不依赖加载顺序：原插件的功能状态机是每帧重试的，
//  hook 装上后下一帧的 dlsym 就会走我们的兜底逻辑。
//

#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>
#import <sys/mman.h>
#import <string.h>
#import <stdint.h>
#import <stdio.h>

#pragma mark - fishhook 精简实现 (基于 facebook/fishhook, MIT)

struct rebinding {
    const char *name;
    void *replacement;
    void **replaced;
};

#include <unistd.h>

static inline uintptr_t page_align(uintptr_t addr) {
    size_t ps = (size_t)sysconf(_SC_PAGESIZE);   // 运行时真实页大小
    return addr & ~((uintptr_t)ps - 1);
}

static int rebind_symbols(struct rebinding rebinds[], size_t nel) {
    if (nel == 0) return 0;
    uint32_t imgCount = _dyld_image_count();

    for (uint32_t img = 0; img < imgCount; img++) {
        const struct mach_header *mh = _dyld_get_image_header(img);
        if (!mh || mh->magic != MH_MAGIC_64) continue;
        struct mach_header_64 *header = (struct mach_header_64 *)mh;
        uintptr_t slide = (uintptr_t)_dyld_get_image_vmaddr_slide(img);

        struct symtab_command  *symtab_cmd  = NULL;
        struct dysymtab_command *dysymtab_cmd = NULL;

        uint8_t *p = (uint8_t *)(header + 1);
        for (uint32_t i = 0; i < header->ncmds; i++) {
            struct load_command *lc = (struct load_command *)p;
            if (lc->cmd == LC_SYMTAB)         symtab_cmd   = (struct symtab_command *)lc;
            else if (lc->cmd == LC_DYSYMTAB)  dysymtab_cmd = (struct dysymtab_command *)lc;
            p += lc->cmdsize;
        }
        if (!symtab_cmd || !dysymtab_cmd) continue;

        struct nlist_64 *symtab   = (struct nlist_64 *)(symtab_cmd->symoff + slide);
        char            *strtab   = (char *)(symtab_cmd->stroff + slide);
        uint32_t        *indirect = (uint32_t *)(dysymtab_cmd->indirectsymoff + slide);
        uint32_t         nsyms    = symtab_cmd->nsyms;

        // 遍历 __DATA / __DATA_CONST 里的符号指针 section
        p = (uint8_t *)(header + 1);
        for (uint32_t i = 0; i < header->ncmds; i++) {
            struct load_command *lc = (struct load_command *)p;
            if (lc->cmd == LC_SEGMENT_64) {
                struct segment_command_64 *seg = (struct segment_command_64 *)lc;
                if (strcmp(seg->segname, "__DATA") == 0 ||
                    strcmp(seg->segname, "__DATA_CONST") == 0) {
                    struct section_64 *sects = (struct section_64 *)(seg + 1);
                    for (uint32_t j = 0; j < seg->nsects; j++) {
                        struct section_64 *s = &sects[j];
                        if (strcmp(s->sectname, "__la_symbol_ptr") != 0 &&
                            strcmp(s->sectname, "__nl_symbol_ptr") != 0) continue;

                        uintptr_t *slots = (uintptr_t *)(s->addr + slide);
                        size_t count = s->size / sizeof(uintptr_t);
                        for (size_t k = 0; k < count; k++) {
                            uint32_t ordinal = s->reserved1 + (uint32_t)k;
                            if (ordinal >= dysymtab_cmd->nindirectsyms) continue;
                            uint32_t symidx = indirect[ordinal];
                            if (symidx >= nsyms || (symidx & 0x80000000)) continue;
                            const char *name = strtab + symtab[symidx].n_un.n_strx;
                            if (!name) continue;

                            for (size_t r = 0; r < nel; r++) {
                                if (strcmp(name, rebinds[r].name) != 0) continue;
                                uintptr_t *slot = &slots[k];
                                if (rebinds[r].replaced) {
                                    *rebinds[r].replaced = (void **)(*slot);
                                }
                                size_t ps = (size_t)sysconf(_SC_PAGESIZE);
                                mprotect((void *)page_align((uintptr_t)slot), ps,
                                         PROT_READ | PROT_WRITE);
                                *slot = (uintptr_t)rebinds[r].replacement;
                                __builtin___clear_cache((char*)slot, (char*)(slot+1));
                                mprotect((void *)page_align((uintptr_t)slot), ps,
                                         PROT_READ | PROT_EXEC);
                            }
                        }
                    }
                }
            }
            p += lc->cmdsize;
        }
    }
    return 0;
}

#pragma mark - 遍历所有 image 的符号表，兜底查找 il2cpp 符号

static void *find_symbol_in_images(const char *target) {
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const struct mach_header *mh = _dyld_get_image_header(i);
        if (!mh || mh->magic != MH_MAGIC_64) continue;
        struct mach_header_64 *header = (struct mach_header_64 *)mh;
        uintptr_t slide = (uintptr_t)_dyld_get_image_vmaddr_slide(i);

        uint8_t *p = (uint8_t *)(header + 1);
        for (uint32_t c = 0; c < header->ncmds; c++) {
            struct load_command *lc = (struct load_command *)p;
            if (lc->cmd == LC_SYMTAB) {
                struct symtab_command *sc = (struct symtab_command *)lc;
                struct nlist_64 *syms = (struct nlist_64 *)(sc->symoff + slide);
                char *strs = (char *)(sc->stroff + slide);
                for (uint32_t s = 0; s < sc->nsyms; s++) {
                    struct nlist_64 *nl = &syms[s];
                    if ((nl->n_type & N_TYPE) != N_SECT) continue;  // 已定义符号
                    if (!(nl->n_type & N_EXT)) continue;            // 外部(导出)符号
                    if (nl->n_value == 0) continue;
                    const char *nm = strs + nl->n_un.n_strx;
                    if (nm && strcmp(nm, target) == 0) {
                        return (void *)(nl->n_value + slide);
                    }
                }
            }
            p += lc->cmdsize;
        }
    }
    return NULL;
}

#pragma mark - hook 函数

static void *(*orig_dlsym)(void *, const char *)  = NULL;
static void *(*orig_dlopen)(const char *, int)    = NULL;

static void *my_dlsym(void *handle, const char *symbol) {
    void *ret = orig_dlsym(handle, symbol);
    if (ret) return ret;

    if (symbol && strncmp(symbol, "il2cpp_", 7) == 0) {
        void *found = find_symbol_in_images(symbol);
        if (found) {
            NSLog(@"[UnityHook] resolved %s -> %p", symbol, found);
            return found;
        }
        NSLog(@"[UnityHook] FAILED resolve %s", symbol);
    }
    return NULL;
}

static void *my_dlopen(const char *path, int mode) {
    if (path && strstr(path, "UnityFramework") != NULL) {
        mode |= RTLD_GLOBAL;
        NSLog(@"[UnityHook] dlopen UnityFramework forced RTLD_GLOBAL");
    }
    return orig_dlopen(path, mode);
}

#pragma mark - constructor

__attribute__((constructor))
static void unity_hook_init(void) {
    NSLog(@"[UnityHook] installing dlsym/dlopen hooks");
    struct rebinding rebinds[] = {
        { "dlsym",  (void *)my_dlsym,  (void **)&orig_dlsym  },
        { "dlopen", (void *)my_dlopen, (void **)&orig_dlopen },
    };
    rebind_symbols(rebinds, 2);
    if (!orig_dlsym)  NSLog(@"[UnityHook] WARN dlsym not hooked");
    if (!orig_dlopen) NSLog(@"[UnityHook] WARN dlopen not hooked");
}
