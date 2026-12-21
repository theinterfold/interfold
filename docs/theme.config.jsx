// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

import { useEffect, useRef } from 'react'
import { Link, useConfig } from 'nextra-theme-docs'
import { useRouter } from 'next/router'
import Footer from './components/Footer'

function Announcement() {
  const text = useRef(null)

  // Nextra 2 assumes one line when positioning the sticky nav and mobile drawer.
  useEffect(() => {
    const bar = text.current?.closest('.nextra-banner-container')
    if (!bar || typeof ResizeObserver === 'undefined') return
    const layout = bar.parentElement
    const resize = () => layout.style.setProperty('--if-bar-height', bar.offsetHeight + 'px')
    const observer = new ResizeObserver(resize)
    observer.observe(bar)
    resize()
    return () => {
      observer.disconnect()
      layout.style.removeProperty('--if-bar-height')
    }
  }, [])

  return (
    <span ref={text} className='if-news'>
      <span className='if-session'>Session</span> is joining the Interfold ecosystem.{' '}
      <a href='https://blog.theinterfold.com/interfold-expands-with-session'>Learn more.</a>
    </span>
  )
}

export default {
  logo: (
    <Link href='https://theinterfold.com' target='_self'>
      <img src='/interfold-logo.png' style={{ maxWidth: '150px', borderRadius: '0px' }} />
    </Link>
  ),
  logoLink: false,

  banner: {
    key: 'interfold-session-2026',
    text: <Announcement />,
  },

  project: {
    link: 'https://github.com/theinterfold/interfold',
  },
  docsRepositoryBase: 'https://github.com/theinterfold/interfold/tree/main/docs',
  darkMode: false,
  nextThemes: {
    defaultTheme: 'light',
  },
  // Brand green, shared with the node dashboard (--accent-deep #1f6b4a).
  primaryHue: 153,
  primarySaturation: 55,

  sidebar: {
    defaultMenuCollapseLevel: 1,
    toggleButton: true,
  },
  toc: {
    backToTop: true,
  },
  editLink: {
    text: 'Edit this page on GitHub →',
  },
  feedback: {
    content: 'Question or correction? Open an issue →',
    labels: 'documentation',
  },
  useNextSeoProps() {
    const { asPath } = useRouter()
    if (asPath !== '/') {
      return {
        titleTemplate: '%s - The Interfold',
      }
    }
  },
  head: function useHead() {
    const {
      frontMatter: { title, description },
    } = useConfig()
    // Static page paths exclude query strings and fragments, including blog referrals.
    const { pathname } = useRouter()
    const canonical = pathname === '/404' ? undefined : `https://docs.theinterfold.com${pathname}`
    return (
      <>
        <title>{title ? title : 'The Interfold'}</title>
        <meta name='title' content={title ? title : 'The Interfold'} />
        <meta
          name='description'
          content={
            description
              ? `${description}`
              : 'An open-source protocol for Encrypted Execution Environments (E3) enabling a new class of secure applications.'
          }
        />

        {canonical && <link rel='canonical' href={canonical} />}
        <meta property='og:type' content='website' />
        {canonical && <meta property='og:url' content={canonical} />}
        <meta property='og:title' content={title ? title : 'The Interfold'} />
        <meta
          property='og:description'
          content={
            description
              ? `${description}`
              : 'Infrastructure for confidential coordination powered by Encrypted Execution Environments (E3).'
          }
        />
        <meta property='og:image' content='https://docs.theinterfold.com/interfold-meta.jpg' />

        <meta property='twitter:card' content='summary_large_image' />
        {canonical && <meta property='twitter:url' content={canonical} />}
        <meta property='twitter:title' content={title ? title : 'The Interfold'} />
        <meta
          property='twitter:description'
          content={
            description
              ? `${description}`
              : 'Infrastructure for confidential coordination powered by Encrypted Execution Environments (E3).'
          }
        />
        <meta property='twitter:image' content='/interfold-meta.jpg' />

        <link rel='apple-touch-icon' sizes='180x180' href='/apple-touch-icon.png' />
        <link rel='icon' type='image/png' sizes='32x32' href='/favicon-32x32.png' />
        <link rel='icon' type='image/png' sizes='16x16' href='/favicon-16x16.png' />
        <link rel='manifest' href='/site.webmanifest' />
        <link rel='mask-icon' href='/safari-pinned-tab.svg' color='#5bbad5' />
        <meta name='msapplication-TileColor' content='#da532c' />
        <meta name='theme-color' content='#ffffff' />
      </>
    )
  },
  footer: {
    component: <Footer />,
  },
  // ... other theme options
}
