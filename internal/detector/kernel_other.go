//go:build !linux

package detector

func readKernel() Kernel {
	return Kernel{}
}
