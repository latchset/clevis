subdir('clevis')
subdir('clevis-pin-tang')
if build_tang_pqc
  subdir('clevis-pin-tang-pqc')
endif
if not get_option('tpm1').disabled()
  subdir('clevis-pin-tpm1')
dracut = dependency('dracut', required: get_option('dracut'))
if dracut.found()
  subdir('clevis')
  subdir('clevis-pin-tang')
  if build_tang_pqc
    subdir('clevis-pin-tang-pqc')
  endif
  if not get_option('tpm1').disabled()
    subdir('clevis-pin-tpm1')
  endif
  subdir('clevis-pin-tpm2')
  subdir('clevis-pin-sss')
  subdir('clevis-pin-null')
  subdir('clevis-pin-pkcs11')
endif
