import { Slot } from '@radix-ui/react-slot'
import { cva, type VariantProps } from 'class-variance-authority'
import { clsx } from 'clsx'
import type { ComponentProps } from 'react'
import { twMerge } from 'tailwind-merge'

const buttonVariants = cva('btn', {
  variants: {variant: {primary: 'btn-primary', ghost: 'btn-ghost', outline: 'btn-outline'}},
  defaultVariants: {variant: 'outline'},
})
type Variant = VariantProps<typeof buttonVariants>['variant']

export function buttonClass(variant?: Variant, className?: string) {
  return twMerge(clsx(buttonVariants({variant}), className))
}

// shadcn/ui Button composition with the ADGuardian theme variants.
export function Button({asChild, variant, className, ...props}: ComponentProps<'button'> &
  VariantProps<typeof buttonVariants> & {asChild?: boolean}) {
  const Component = asChild ? Slot : 'button'
  return <Component data-slot="button" className={buttonClass(variant, className)} {...props}/>
}
