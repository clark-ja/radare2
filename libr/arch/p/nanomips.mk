OBJ_NANOMIPS=p/nanomips_gnu/plugin.o
OBJ_NANOMIPS+=p/nanomips_gnu/nanomips-dis.o
OBJ_NANOMIPS+=p/nanomips_gnu/nanomips-opc.o

STATIC_OBJ+=$(OBJ_NANOMIPS)
TARGET_NANOMIPS=arch_nanomips.$(EXT_SO)

ifeq ($(WITHPIC),1)
ALL_TARGETS+=$(TARGET_NANOMIPS)

$(TARGET_NANOMIPS): $(OBJ_NANOMIPS)
	$(CC) $(call libname,arch_nanomips) $(LDFLAGS) $(CFLAGS) \
		-o arch_nanomips.$(EXT_SO) $(OBJ_NANOMIPS)
endif
