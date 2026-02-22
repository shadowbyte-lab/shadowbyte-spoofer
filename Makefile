ARCH        = x86_64
CC          = gcc

# Flags essenciais para compatibilidade UEFI e prevenção de Invalid Opcode (#UD)
CFLAGS      = -Wall -Wextra -fno-stack-protector -fpic -fshort-wchar \
              -mno-red-zone -mno-mmx -mno-sse \
              -DEFI_FUNCTION_WRAPPER \
              -I/usr/include/efi \
              -I/usr/include/efi/$(ARCH) \
              -I/usr/include/efi/protocol \
              -Isrc

LDFLAGS     = -nostdlib -znocombreloc \
              -T /usr/lib/elf_$(ARCH)_efi.lds \
              -shared -Bsymbolic \
              -L/usr/lib \
              /usr/lib/crt0-efi-$(ARCH).o

LIBS        = -lefi -lgnuefi

TARGET      = build/bootloader.efi

# Lista de arquivos fonte
SRCS        = src/main.c src/display.c src/prng.c src/hwprofiles.c \
              src/smbios.c src/acpi.c src/pci.c src/memory.c \
              src/nic.c src/disk.c src/utils.c src/antivm.c src/edid.c \
              src/uefivar.c src/tpm.c src/cpuid.c src/memmap.c src/bstable.c
OBJS        = $(patsubst src/%.c, build/%.o, $(SRCS))

# Localização comum do Shell EFI no Linux (Ubuntu/Debian/Arch)
# Usado apenas para testar se o seu Chainloader consegue carregar 'algo' após o spoof
SHELL_SRC   = /usr/share/edk2-shell/x64/Shell.efi

all: $(TARGET)

build/%.o: src/%.c
	@mkdir -p build
	$(CC) $(CFLAGS) -c $< -o $@

build/bootloader.so: $(OBJS)
	ld $(LDFLAGS) $(OBJS) -o $@ $(LIBS)

$(TARGET): build/bootloader.so
	objcopy -j .text -j .sdata -j .data -j .dynamic \
	        -j .dynsym -j .rel -j .rela -j .reloc \
	        --target=efi-app-$(ARCH) $< $@

clean:
	rm -rf build esp.img

run: $(TARGET)
	@echo "[*] Criando imagem de disco ESP limpa..."
	@dd if=/dev/zero of=esp.img bs=1M count=64 2>/dev/null
	@mkfs.fat -F 32 esp.img 2>/dev/null
	@mmd -i esp.img ::/EFI ::/EFI/BOOT
	
	@echo "[*] Instalando Noct Spoofer como Bootloader Principal..."
	@mcopy -i esp.img build/bootloader.efi ::/EFI/BOOT/BOOTX64.EFI
	
	@echo "[*] Preparando ambiente para teste de Chainloading..."
	@if [ -f $(SHELL_SRC) ]; then \
		mcopy -i esp.img $(SHELL_SRC) ::/shellx64.efi; \
		echo "[+] Shell EFI real copiado para FS0:/shellx64.efi"; \
	else \
		echo "[!] Aviso: Shell EFI não encontrado em $(SHELL_SRC)."; \
		echo "[!] O Chainload vai falhar no QEMU, mas o sistema travará em 'hlt' com segurança."; \
	fi

	@echo "[*] Iniciando QEMU com Firmware OVMF..."
	qemu-system-x86_64 \
	    -bios /usr/share/ovmf/OVMF.fd \
	    -drive format=raw,file=esp.img \
	    -net none \
	    -display gtk \
	    -serial stdio

.PHONY: all clean run