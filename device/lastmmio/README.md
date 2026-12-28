# lastmmio

Shows the last register accesses of a driver after a hang that left no log.

Reading some registers at the wrong moment never ends. The CPU stays in that
read, the others stop as soon as they need the same bus, and a little later the
watchdog resets the router. Nothing gets to the log. I wrote this to find such a
read in b43-next: it was the template RAM, read for debugfs while the MAC was
running.

`lastmmio.ko` keeps the last accesses of each CPU in memory that a reset does
not clear. Each one is written there before it is done, so a read that never
ended is there without a value. After the reset the module prints what it
finds. The driver's sources don't change: `lastmmio.h` is put in front of them
at the build and takes the place of `readl()`, `writel()` and the like.

## Needs

- memory that keeps its content over a reset. On the BCM6764 I use the 512
  bytes of the NAND controller's buffer at `0xff801c00`. My board has SPI NAND,
  so nothing else uses it. A piece of RAM taken from the kernel (`memmap=` or
  `reserved-memory`) works too, if the boot loader leaves it alone. I tried
  that only in a virtual machine;
- the kernel's build tree and the driver's sources;
- a watchdog or a reset button. Without power the content is gone.

## Build

```sh
make KDIR=/path/to/kernel ARCH=arm CROSS_COMPILE=arm-linux-gnueabi-
```

Then the driver, with two more arguments for its usual `make`:

```sh
make ... KCFLAGS="-include /path/to/lastmmio/lastmmio.h" \
	KBUILD_EXTRA_SYMBOLS=/path/to/lastmmio/Module.symvers
```

If the driver reaches its registers through functions of another module, that
module has to be built with the header too. b43-next with
`B43_NEXT_KERNEL_BUS=y` goes through the kernel's bcma, so on its own it leaves
the memory empty.

## Use

```sh
insmod lastmmio.ko phys=0xff801c00 size=512
insmod b43-next.ko      # the one built with lastmmio.h
# ... it hangs, the watchdog resets the router ...
insmod lastmmio.ko phys=0xff801c00 size=512
dmesg | grep lastmmio
```

This is from my BCM6764, shortened to the last lines of two CPUs:

```
lastmmio: CPU 2: the last at 222464 ms after its boot
lastmmio: CPU 2: 90001130 = 0000034c
lastmmio: CPU 2: 90001134 : 00002f32
lastmmio: CPU 2: 98001128 : never ended
lastmmio: CPU 3: the last at 222464 ms after its boot
lastmmio: CPU 3: 98001134 : af80ffff
lastmmio: CPU 3: 98001130 = 0000061c
lastmmio: CPU 3: 98001134 : never ended
```

CPU 3 was reading the template RAM of the 2.4 GHz radio, which is at
`0x98000000`: it writes the address to 0x130 and reads 0x134. That read stopped
the radio, and CPU 2 got stuck in its interrupt status, 0x128.

Addresses are physical, `:` is a read and `=` a write. The last line of a CPU
is its last access. Several accesses to the same register in a row are one
line, with the last value.

## Limits

- It sees `readb()` to `writel()` and `ioread8()` to `iowrite32()`. Block
  transfers and the `_relaxed()` functions are not in it.
- The addresses are the lower 32 bits. A byte at an odd address is shown at the
  even one before it.
- 512 bytes are 15 accesses for each of four CPUs.
- Every access takes a little longer, so a race may show up more often or less.
