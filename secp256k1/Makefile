CROSS_DLL ?= 0
TARGET = libsecp256k1
ifeq ($(CROSS_DLL),1)
PLATFORM = windows
ARCH = amd64
else ifeq ($(OS),Windows_NT)
PLATFORM = windows
ARCH = amd64
else
PLATFORM = $(shell uname -s | tr A-Z a-z)
ARCH = $(shell uname -m)
endif

# Paths
# Sourced from secp256k1-zkp for Liquid support; can be swapped to upstream
# bitcoin-core/secp256k1 in the future.
LIB_DIR = secp256k1-zkp
BUILD_DIR = build

# Tools
ifeq ($(PLATFORM),windows)
TOOLCHAIN_PREFIX ?= x86_64-w64-mingw32-
else
TOOLCHAIN_PREFIX ?= 
endif

CC := $(TOOLCHAIN_PREFIX)gcc
ifeq ($(OS),Windows_NT)
MKDIR_P = mkdir
RM_R = rmdir /s /q
else
MKDIR_P = mkdir -p
RM_R = rm -r
endif

# C sources
C_SOURCES = $(addprefix $(LIB_DIR)/src/,\
	secp256k1.c \
	precomputed_ecmult.c \
	precomputed_ecmult_gen.c \
	)

# C includes
C_INCLUDES =  \
	$(LIB_DIR) \
	$(LIB_DIR)/src

# Precomputed tables for verification (ECMULT_WINDOW_SIZE) and for signing
# (COMB_BLOCKS, COMB_TEETH). Both default to the smallest ones, so that this
# stays a configuration the flash-limited devices embit runs on can share.
ECMULT_WINDOW_SIZE ?= 4
COMB_BLOCKS ?= 2
COMB_TEETH ?= 5

# C defines: the modules embit binds, and the table sizes
C_DEFS =  \
	ENABLE_MODULE_ECDH=1 \
	ENABLE_MODULE_RECOVERY=1 \
	ENABLE_MODULE_EXTRAKEYS=1 \
	ENABLE_MODULE_SCHNORRSIG=1 \
	ENABLE_MODULE_GENERATOR=1 \
	ENABLE_MODULE_RANGEPROOF=1 \
	ENABLE_MODULE_SURJECTIONPROOF=1 \
	ECMULT_WINDOW_SIZE=$(ECMULT_WINDOW_SIZE) \
	COMB_BLOCKS=$(COMB_BLOCKS) \
	COMB_TEETH=$(COMB_TEETH)

ifeq ($(PLATFORM),windows)
C_DEFS += _WIN32 SECP256K1_DLL_EXPORT
endif

# OPT=-Os trades speed for about half the code size; EXTRA_CFLAGS takes
# target flags such as -march without replacing the flags below.
OPT ?= -O2
EXTRA_CFLAGS ?=

OBJS := $(addprefix $(BUILD_DIR)/,$(notdir $(C_SOURCES:.c=.o)))
vpath %.c $(sort $(dir $(C_SOURCES)))

DEPS := $(OBJS:.o=.d)

ifeq ($(PLATFORM),windows)
CFLAGS = $(OPT) -std=c99 -MMD -MP -Werror -Wno-unused-function \
	$(addprefix -I,$(C_INCLUDES)) $(addprefix -D,$(C_DEFS)) $(EXTRA_CFLAGS)
else
CFLAGS = -fPIC $(OPT) -MMD -MP -Werror -Wno-unused-function \
	$(addprefix -I,$(C_INCLUDES)) $(addprefix -D,$(C_DEFS)) $(EXTRA_CFLAGS)
endif

ifeq ($(PLATFORM),windows)
# --no-insert-timestamp keeps the PE32 COFF header's timestamp at 0 so
# successive builds of the same source produce byte-identical .dll files.
# Without it, mingw-w64 fills the slot with wall-clock time and the hash
# changes on every build.
LDFLAGS = -shared -s \
	-Wl,--subsystem,windows,--no-insert-timestamp,--out-implib,$(BUILD_DIR)/$(TARGET).a
EXT = .dll
else ifeq ($(PLATFORM),darwin)
LDFLAGS = -dynamiclib
EXT = .dylib
else
LDFLAGS = -shared
EXT = .so
endif

$(BUILD_DIR)/$(TARGET)_$(PLATFORM)_$(ARCH)$(EXT): $(OBJS) Makefile
	$(CC) $(OBJS) -o $@ $(LDFLAGS)

$(BUILD_DIR)/%.o: %.c Makefile | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR):
	$(MKDIR_P) "$(BUILD_DIR)"

.PHONY: clean

clean:
	$(RM_R) "$(BUILD_DIR)"

-include $(DEPS)
