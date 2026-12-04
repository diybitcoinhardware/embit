try:
    from micropython import const
except:
    const = lambda x: x
